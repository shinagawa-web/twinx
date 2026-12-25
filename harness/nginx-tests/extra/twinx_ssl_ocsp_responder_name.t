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

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate_key server.key;
        ssl_certificate server.crt;

        ssl_verify_client on;
        ssl_client_certificate root.crt;
        ssl_ocsp leaf;
        ssl_ocsp_responder http://localhost:%%PORT_8081%%/ocsp;

        add_header X-Verify $ssl_client_verify always;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate_key end.key;
        ssl_certificate end.crt;
        ssl_trusted_certificate root.crt;

        ssl_stapling on;
        ssl_stapling_responder http://localhost:%%PORT_8082%%/staple;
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
EOF

foreach my $name ('root', 'server') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

system("openssl req -new "
	. "-config $d/openssl.conf -subj /CN=end/ "
	. "-out $d/end.csr -keyout $d/end.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for end: $!\n";

$t->write_file('certserial', '1000');
$t->write_file('certindex', '');

system("openssl ca -batch -config $d/ca.conf "
	. "-keyfile $d/root.key -cert $d/root.crt "
	. "-subj /CN=end/ -in $d/end.csr -out $d/end.crt "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't sign certificate for end: $!\n";

system("openssl ocsp -issuer $d/root.crt -cert $d/end.crt "
	. "-reqout $d/req.der >>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP request: $!\n";

system("openssl ocsp -index $d/certindex -CA $d/root.crt "
	. "-rsigner $d/root.crt -rkey $d/root.key "
	. "-reqin $d/req.der -respout $d/resp.der -ndays 1 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP response: $!\n";

$t->run_daemon(\&http_daemon, $d, port(8081));
$t->run_daemon(\&http_daemon, $d, port(8082));
$t->waitforsocket("127.0.0.1:" . port(8081));
$t->waitforsocket("127.0.0.1:" . port(8082));
$t->run()->plan(8);

like(get($d), qr/^X-Verify: SUCCESS\r$/m, 'ssl_ocsp, client verified');
like(asked($t, 8081), qr!^GET /ocsp/\S+ HTTP/1\.0\r$!m, 'ssl_ocsp, asked');
like(asked($t, 8081), qr/^Host: localhost\r$/m, 'ssl_ocsp, host');

my $stapled = '';
for (1 .. 50) {
	$stapled = `openssl s_client -connect 127.0.0.1:${\ port(8444)} -status </dev/null 2>&1`;
	last if $stapled =~ /OCSP Response Status: successful/;
	select undef, undef, undef, 0.1;
}

like($stapled, qr/OCSP Response Status: successful/, 'ssl_stapling, stapled');
like(asked($t, 8082), qr!^GET /staple/\S+ HTTP/1\.0\r$!m,
	'ssl_stapling, asked');
like(asked($t, 8082), qr/^Host: localhost\r$/m, 'ssl_stapling, host');

like(tested($t, 'ssl_verify_client on; ssl_client_certificate root.crt;'
	. ' ssl_ocsp on; ssl_ocsp_responder http://nosuch.invalid:8081/;'),
	qr!\[emerg\] .*host not found in OCSP responder "nosuch.invalid:8081/" in "ssl_ocsp_responder".*test failed!s,
	'ssl_ocsp, name not found');
like(tested($t, 'ssl_trusted_certificate root.crt; ssl_stapling on;'
	. ' ssl_stapling_responder http://nosuch.invalid/;'),
	qr!\[warn\] .*"ssl_stapling" ignored, host not found in OCSP responder "nosuch.invalid/" in the certificate.*test is successful!s,
	'ssl_stapling, name not found');

sub asked {
	my ($t, $port) = @_;
	my $file = "asked.$port";
	return -e $t->testdir() . "/$file" ? $t->read_file($file) : '';
}

sub tested {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', '%%TEST_GLOBALS%% events { }'
		. ' http { %%TEST_GLOBALS_HTTP%% server {'
		. ' listen 127.0.0.1:8445 ssl; ssl_certificate end.crt;'
		. " ssl_certificate_key end.key; $conf } }");

	return scalar `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log 2>&1`;
}

sub get {
	my ($d) = @_;
	my $s = http(
		"GET / HTTP/1.0\nHost: localhost\n\n",
		start => 1, PeerAddr => '127.0.0.1:' . port(8443),
		SSL => 1,
		SSL_cert_file => "$d/end.crt",
		SSL_key_file => "$d/end.key"
	) || return '';
	return http_end($s);
}

sub http_daemon {
	my ($d, $port) = @_;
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
			$headers .= $_;
			last if (/^\x0d?\x0a?$/);
		}

		next unless $headers =~ /^GET\s+\/([^ ]+)\s+HTTP/i;

		open my $c, '>>', "$d/asked.$port" or die "Can't open: $!";
		print $c $headers;
		close $c;

		local $/;
		open my $fh, '<', "$d/resp.der" or die "Can't open resp.der: $!";
		binmode $fh;
		my $content = <$fh>;
		close $fh;

		print $client <<"EOF" . $content;
HTTP/1.1 200 OK
Connection: close
Content-Type: application/ocsp-response

EOF
	}
}
