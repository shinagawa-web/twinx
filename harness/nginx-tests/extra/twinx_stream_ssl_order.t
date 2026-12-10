#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl stream stream_ssl stream_map stream_return/)
	->has_daemon('openssl')->plan(50);

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/cert.pem -keyout $d/cert.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->write_file('error.log', '');

my $first = 'listen 127.0.0.1:8443 ssl; return a;';
my $second = 'listen 127.0.0.1:8444 ssl; return a;';
my $cert = 'ssl_certificate cert.pem; ssl_certificate_key cert.key;';
my $missing = 'ssl_certificate missing.pem; ssl_certificate_key missing.key;';
my $cipher = 'ssl_ciphers NOSUCH-CIPHER;';
my $flag = 'ssl_prefer_server_ciphers bad;';
my $command = 'ssl_conf_command NoSuchCommand 1;';

my $bad_cipher = qr/SSL_CTX_set_cipher_list\("NOSUCH-CIPHER"\) failed/;
my $bad_flag = qr/invalid value "bad" in "ssl_prefer_server_ciphers" directive/;
my $bad_command = qr/SSL_CONF_cmd\("NoSuchCommand", "1"\) failed/;
my $bad_cert = qr/cannot load certificate "[^"]*missing\.pem"/;

like(said($t, "server { $first $cert } server { $second $cert }"),
	qr/test is successful/, 'no error');

like(said($t, "server { $first $cert $cipher }"
	. " server { $second $cert $flag }"),
	$bad_flag,
	'a reading error in a later server wins over a cipher');
like(said($t, "server { $first $cert $command }"
	. " server { $second $cert $flag }"),
	$bad_flag,
	'a reading error in a later server wins over a command');
like(said($t, "server { $first $cert $cipher } map_hash_max_size bad;"),
	qr/"map_hash_max_size" directive invalid number/,
	'a wrong hash size wins over a cipher');

like(said($t, "server { $first $cert $cipher }", 'order_unknown;'),
	$bad_cipher, 'a cipher is checked when stream ends');

like(said($t, "server { $first $missing $cipher }"),
	$bad_cipher, 'a cipher is checked before the certificate');
like(said($t, "server { $first $cert $cipher ssl_verify_client on; }"),
	$bad_cipher, 'a cipher is checked before ssl_verify_client');
like(said($t, "server { $first $missing $command }"),
	$bad_cert, 'a certificate loads before a command is applied');
like(said($t, "server { $first $cert $command ssl_dhparam missing.dh; }"),
	qr/missing\.dh/, 'dhparam loads before a command is applied');

like(said($t, "server { $first $missing } server { $second $cert $cipher }"),
	$bad_cert, 'a certificate wins over a cipher in a later server');
like(said($t, "server { $first $cert $command }"
	. " server { $second $cert $cipher }"),
	$bad_command, 'a command wins over a cipher in a later server');
like(said($t, "server { $first $cert $cipher }"
	. " server { $second ssl_certificate cert.pem; }"),
	$bad_cipher, 'a cipher wins over a missing key in a later server');
like(said($t, "server { $first $cert $cipher } server { $second }"),
	$bad_cipher, 'a cipher wins over a later server without certificate');

my $reject = 'ssl_reject_handshake on;';
my $plain = 'listen 127.0.0.1:8446 ssl;';

like(said($t, "server { $first $reject }", "server { $plain $reject }"),
	qr/test is successful/, 'ssl_reject_handshake without certificate');
like(said($t, "server { $first $reject $cipher }"),
	$bad_cipher, 'a cipher is checked without certificate');
like(said($t, "server { $first $reject $command }"),
	$bad_command, 'a command is applied without certificate');
like(said($t, "server { $first $reject $command ssl_dhparam missing.dh; }"),
	qr/missing\.dh/, 'dhparam loads before a command without certificate');
like(said($t, '', "server { $plain $reject $cipher }"),
	$bad_cipher, 'a cipher is checked without certificate in http');
like(said($t, '', "server { $plain $reject $command }"),
	$bad_command, 'a command is applied without certificate in http');
like(said($t, '', "server { $plain $missing $cipher }"),
	$bad_cipher, 'a cipher is checked before the certificate in http');

my $verify = 'ssl_verify_client on;';
my $no_key = 'ssl_certificate cert.pem;';
my $stapling = 'ssl_stapling on; ssl_certificate_compression on;';
my $ocsp = 'ssl_verify_client optional_no_ca; ssl_ocsp on;';
my $proxy = 'listen 127.0.0.1:8445; proxy_pass 127.0.0.1:8081;'
	. ' proxy_ssl on; proxy_ssl_verify on;';

my $bad_key = qr/no "ssl_certificate_key" is defined for certificate "cert\.pem"/;
my $bad_ca = qr/no ssl_client_certificate or ssl_trusted_certificate for/;
my $bad_proxy = qr/no proxy_ssl_trusted_certificate for proxy_ssl_verify/;

like(said($t, "server { $first $no_key }"), $bad_key, 'a missing key');

for (['a missing key', "$first $no_key"],
	['a missing CA', "$first $cert $verify"],
	['an ssl_ocsp conflict', "$first $cert $ocsp"],
	['a stapling conflict', "$first $cert $stapling"],
	['a missing proxy CA', $proxy])
{
	my ($name, $server) = @$_;
	like(said($t, "server { $server } server { $second $cert $flag }"),
		$bad_flag, "a reading error in a later server wins over $name");
}

like(said($t, "server { $first $missing $verify }"),
	$bad_cert, 'a certificate loads before a missing CA is found');
like(said($t, "server { $first $cert $verify $command }"),
	$bad_ca, 'a missing CA wins over a command');
like(said($t, "server { $first $cert $ocsp ssl_trusted_certificate missing.ca; }"),
	qr/missing\.ca/, 'a trusted certificate loads before an ssl_ocsp conflict');
like(said($t, "server { $first $reject $verify }"),
	$bad_ca, 'a missing CA without certificate');
like(said($t, "server { $first } server { $second $missing }"),
	$bad_cert, 'a certificate wins over an earlier server without one');
like(said($t, "server { $first $missing } server { $proxy }"),
	$bad_proxy, 'a missing proxy CA wins over a certificate');

my $to = 'listen 127.0.0.1:8445; proxy_pass 127.0.0.1:8081; proxy_ssl on;';
my $to_off = 'listen 127.0.0.1:8445; proxy_pass 127.0.0.1:8081;';
my $to_command = 'proxy_ssl_conf_command NoSuchCommand 1;';
my $to_cipher = 'proxy_ssl_ciphers NOSUCH-CIPHER;';
my $to_no_key = 'proxy_ssl_certificate cert.pem;';
my $to_key = 'proxy_ssl_certificate_key cert.key;';
my $to_missing = 'proxy_ssl_certificate missing.pem;'
	. ' proxy_ssl_certificate_key missing.key;';
my $to_verify = 'proxy_ssl_verify on;';
my $to_ca = 'proxy_ssl_trusted_certificate cert.pem;';
my $to_bad_ca = 'proxy_ssl_trusted_certificate missing.ca;';
my $to_crl = 'proxy_ssl_crl missing.crl;';

my $bad_to_key = qr/no "proxy_ssl_certificate_key" is defined for certificate "cert\.pem"$/m;
my $bad_to_var = qr/no "proxy_ssl_certificate_key" is defined for certificate "\$ssl_server_name\.pem"$/m;
my $ok = qr/test is successful/;

for (['a missing proxy key', "$to $to_no_key", $bad_to_key],
	['a missing proxy key with variables',
		"$to proxy_ssl_certificate \$ssl_server_name.pem;", $bad_to_var],
	['an empty proxy certificate',
		"$to proxy_ssl_certificate '';", $ok],
	['a proxy certificate and key', "$to $to_no_key $to_key", $ok],
	['no check without proxy_ssl',
		"$to_off $to_cipher $to_no_key $to_verify $to_command", $ok],
	['a proxy cipher before a missing key',
		"$to $to_command $to_verify $to_no_key $to_cipher", $bad_cipher],
	['a missing proxy key before a missing CA',
		"$to $to_command $to_verify $to_no_key", $bad_to_key],
	['a proxy certificate before a missing CA',
		"$to $to_command $to_verify $to_missing", $bad_cert],
	['a proxy certificate before a command',
		"$to $to_command $to_missing", $bad_cert],
	['a missing proxy CA before a command',
		"$to $to_command $to_verify", $bad_proxy],
	['an empty proxy CA',
		"$to $to_verify proxy_ssl_trusted_certificate '';", $bad_proxy],
	['a proxy CA before a CRL',
		"$to $to_command $to_verify $to_crl $to_bad_ca", qr/missing\.ca/],
	['a proxy CRL before a command',
		"$to $to_command $to_verify $to_crl $to_ca", qr/missing\.crl/],
	['no proxy CA or CRL without verify', "$to $to_bad_ca $to_crl", $ok],
	['a proxy command', "$to $to_command", $bad_command])
{
	my ($name, $server, $expected) = @$_;
	like(said($t, "server { $server }"), $expected, $name);
}

like(said($t, "proxy_ssl on; $to_no_key server { $to_off $to_key }"),
	$ok, 'a proxy key in the server');
like(said($t, "proxy_ssl on; $to_no_key server { $to_off }"),
	$bad_to_key, 'a missing proxy key inherited by the server');
like(said($t, "proxy_ssl on; $to_missing $to_command"
	. " server { $to_off proxy_ssl off; }"),
	$ok, 'no check in stream when the server turns proxy_ssl off');

sub said {
	my ($t, $stream, $http) = @_;
	my $d = $t->testdir();
	$http = '' unless defined $http;

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

stream {
    $stream
}

http {
    %%TEST_GLOBALS_HTTP%%
    $http
}
EOF

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return $t->read_file('test.err');
}
