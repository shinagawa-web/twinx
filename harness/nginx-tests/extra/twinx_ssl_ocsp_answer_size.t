#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no OCSP support in BoringSSL')
	if $t->has_module('BoringSSL');

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key server.key;
    ssl_certificate server.crt;

    ssl_verify_client on;
    ssl_client_certificate root.crt;
    ssl_ocsp leaf;

    add_header X-Verify $ssl_client_verify always;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/plain;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/full;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_ocsp_responder http://127.0.0.1:8081/over;
    }
}

END

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
x509_extensions = myca_extensions
[ req_distinguished_name ]
[ myca_extensions ]
basicConstraints = critical,CA:TRUE
EOF

$t->write_file('ca.conf', <<EOF);
[ ca ]
default_ca = myca

[ myca ]
new_certs_dir = $d
database = $d/certindex
default_md = sha256
policy = myca_policy
serial = $d/certserial
default_days = 1

[ myca_policy ]
commonName = supplied

[ signer ]
extendedKeyUsage = OCSPSigning
EOF

foreach my $name ('root', 'server') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('certserial', '1000');
$t->write_file('certindex', '');
$t->write_file('index.html', '');

issue($d, 'end', '');

system("openssl ocsp -issuer $d/root.crt -cert $d/end.crt "
	. "-reqout $d/req.der >>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP request: $!\n";

issue($d, 'signer', '-extensions signer');

system("openssl ocsp -index $d/certindex -CA $d/root.crt "
	. "-rsigner $d/signer.crt -rkey $d/signer.key "
	. "-reqin $d/req.der -respout $d/resp.der -ndays 1 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP response: $!\n";

$t->run_daemon(\&http_daemon, $d, port(8081));
$t->run()->plan(3);

$t->waitforsocket("127.0.0.1:" . port(8081));

my $failed = '400 FAILED:certificate status request failed';

is(get($d, 8443), '200 SUCCESS', 'answer that fits');
is(get($d, 8444), '200 SUCCESS', 'answer of 16384 bytes, head included');
is(get($d, 8445), $failed, 'answer of 16385 bytes, head included');

sub issue {
	my ($d, $name, $options) = @_;

	system("openssl req -new "
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.csr -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create request for $name: $!\n";

	system("openssl ca -batch -config $d/ca.conf $options "
		. "-keyfile $d/root.key -cert $d/root.crt "
		. "-subj /CN=$name/ -in $d/$name.csr -out $d/$name.crt "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't sign certificate for $name: $!\n";
}

sub get {
	my ($d, $port) = @_;
	my $s = http(
		"GET / HTTP/1.0\nHost: localhost\n\n",
		start => 1, PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_cert_file => "$d/end.crt",
		SSL_key_file => "$d/end.key"
	) || return;
	my $r = http_end($s) // '';
	my ($status) = $r =~ m!^HTTP/1.1 (\d+)!;
	my ($verify) = $r =~ /^X-Verify: (.*?)\r$/m;
	return join ' ', $status // '', $verify // '';
}

sub http_daemon {
	my ($d, $port) = @_;
	my %size = (plain => 0, full => 16384, over => 16385);

	open my $fh, '<', "$d/resp.der" or die "Can't open resp.der: $!";
	binmode $fh;
	my $content = do { local $/; <$fh> };
	close $fh;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $headers = '';

		while (<$client>) {
			Test::Nginx::log_core('||', $_);
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		next unless $headers =~ /^GET\s+\/(\w+)\/[^ ]+\s+HTTP/i;

		my $head = "HTTP/1.1 200 OK\x0d\x0a"
			. "Connection: close\x0d\x0a"
			. "Content-Type: application/ocsp-response\x0d\x0a"
			. "X-Fill: ";
		my $fill = $size{$1} - length("$head\x0d\x0a\x0d\x0a$content");

		print $client $head . 'a' x ($fill > 0 ? $fill : 0)
			. "\x0d\x0a\x0d\x0a" . $content;
	}
}
