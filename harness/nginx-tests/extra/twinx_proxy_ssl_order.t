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
	->has(qw/http http_ssl http_v2 proxy grpc uwsgi/)
	->has_daemon('openssl')->plan(61);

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

my $bad_cipher = qr/SSL_CTX_set_cipher_list\("NOSUCH-CIPHER"\) failed/;
my $bad_command = qr/SSL_CONF_cmd\("NoSuchCommand", "1"\) failed/;
my $bad_cert = qr/cannot load certificate "[^"]*missing\.pem"/;
my $ok = qr/test is successful/;

for (['proxy', 'https://', 'http://'],
	['grpc', 'grpcs://', 'grpc://'],
	['uwsgi', 'suwsgi://', 'uwsgi://'])
{
	my ($m, $tls, $plain) = @$_;

	my $pass = "${m}_pass ${tls}127.0.0.1:8081;";
	my $off = "${m}_pass ${plain}127.0.0.1:8081;";
	my $var = "${m}_pass " . ($m eq 'proxy' ? 'http://' : '') . '$host;';
	my $command = "${m}_ssl_conf_command NoSuchCommand 1;";
	my $cipher = "${m}_ssl_ciphers NOSUCH-CIPHER;";
	my $no_key = "${m}_ssl_certificate cert.pem;";
	my $key = "${m}_ssl_certificate_key cert.key;";
	my $missing = "${m}_ssl_certificate missing.pem;"
		. " ${m}_ssl_certificate_key missing.key;";
	my $verify = "${m}_ssl_verify on;";
	my $ca = "${m}_ssl_trusted_certificate cert.pem;";
	my $bad_ca = "${m}_ssl_trusted_certificate missing.ca;";
	my $crl = "${m}_ssl_crl missing.crl;";

	my $bad_key = qr/no "${m}_ssl_certificate_key" is defined for certificate "cert\.pem"$/m;
	my $bad_var = qr/no "${m}_ssl_certificate_key" is defined for certificate "\$host\.pem"$/m;
	my $no_ca = qr/no ${m}_ssl_trusted_certificate for ${m}_ssl_verify$/m;

	for (['a missing key', '', "$pass $no_key", $bad_key],
		['a missing key with variables', '',
			"$pass ${m}_ssl_certificate \$host.pem;", $bad_var],
		['an empty certificate', '', "$pass ${m}_ssl_certificate '';", $ok],
		['a key in the location and a certificate in the server', $no_key,
			"$pass $key", $ok],
		['no check without TLS', "$cipher $missing $verify $bad_ca $command",
			$off, $ok],
		['a cipher before a missing key', '',
			"$pass $command $verify $no_key $cipher", $bad_cipher],
		['a missing key before a missing CA', '',
			"$pass $command $verify $no_key", $bad_key],
		['a certificate before a missing CA', '',
			"$pass $command $verify $missing", $bad_cert],
		['a certificate before a command', '',
			"$pass $command $missing", $bad_cert],
		['a missing CA before a command', '',
			"$pass $command $verify", $no_ca],
		['an empty CA', '',
			"$pass $verify ${m}_ssl_trusted_certificate '';", $no_ca],
		['a CA before a CRL', '',
			"$pass $command $verify $crl $bad_ca", qr/missing\.ca/],
		['a CRL before a command', '',
			"$pass $command $verify $crl $ca", qr/missing\.crl/],
		['a command', '', "$pass $command", $bad_command],
		['an inherited cipher', $cipher, $pass, $bad_cipher],
		['an inherited missing key', $no_key, $pass, $bad_key],
		['an inherited missing CA', $verify, $pass, $no_ca],
		['an inherited command', $command, $pass, $bad_command],
		['a cipher with a pass in variables', '', "$var $cipher",
			$bad_cipher])
	{
		my ($name, $server, $location, $expected) = @$_;
		like(said($t, "$server location / { $location }"), $expected,
			"$m: $name");
	}
}

my $grpc = 'location /g { grpc_pass grpcs://127.0.0.1:8081; grpc_ssl_verify on; }';
my $uwsgi = 'location /u { uwsgi_pass suwsgi://127.0.0.1:8081; uwsgi_ssl_verify on; }';
my $proxy = 'location /p { proxy_pass https://127.0.0.1:8081; proxy_ssl_verify on; }';
my $flag = 'location /f { log_not_found bad; }';

like(said($t, "$grpc $uwsgi $proxy"), qr/no proxy_ssl_trusted_certificate/,
	'proxy is checked before uwsgi and grpc');
like(said($t, "$grpc $uwsgi"), qr/no uwsgi_ssl_trusted_certificate/,
	'uwsgi is checked before grpc');
like(said($t, "$proxy $flag"),
	qr/invalid value "bad" in "log_not_found" directive/,
	'a reading error in a later location wins over a missing CA');
like(said($t, "$proxy order_unknown;"), qr/unknown directive "order_unknown"/,
	'an unknown directive wins over a missing CA');

sub said {
	my ($t, $server) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8080;
        $server
    }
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
