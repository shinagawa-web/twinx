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

    ssl_certificate_key end.key;
    ssl_certificate end.crt;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_verify_client on;
        ssl_client_certificate root.crt;
        ssl_ocsp leaf;
        ssl_ocsp_responder http://127.0.0.1:%%PORT_8082%%/;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_verify_client on;
        ssl_client_certificate root.crt;
        ssl_ocsp leaf;
        ssl_ocsp_responder http://127.0.0.1:%%PORT_8081%%/;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_trusted_certificate root.crt;
        ssl_stapling on;
        ssl_stapling_responder http://127.0.0.1:%%PORT_8082%%/;
    }

    server {
        listen       127.0.0.1:8446 ssl;
        server_name  localhost;

        ssl_trusted_certificate root.crt;
        ssl_stapling on;
        ssl_stapling_responder http://127.0.0.1:%%PORT_8081%%/;
    }

    server {
        listen       127.0.0.1:8447 ssl;
        server_name  localhost;

        ssl_verify_client on;
        ssl_client_certificate root.crt;
        ssl_ocsp leaf;
        ssl_ocsp_responder http://127.0.0.1:%%PORT_8083%%/;

        add_header X-Verify $ssl_client_verify always;
    }

    server {
        listen       127.0.0.1:8448 ssl;
        server_name  localhost;

        ssl_trusted_certificate root.crt;
        ssl_stapling on;
        ssl_stapling_responder http://127.0.0.1:%%PORT_8083%%/;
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

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=root/ "
	. "-out $d/root.crt -keyout $d/root.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for root: $!\n";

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

$t->write_file('emptyindex', '');

system("openssl ocsp -issuer $d/root.crt -cert $d/end.crt "
	. "-reqout $d/req.der >>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP request: $!\n";

system("openssl ocsp -index $d/emptyindex -CA $d/root.crt "
	. "-rsigner $d/root.crt -rkey $d/root.key "
	. "-reqin $d/req.der -respout $d/unknown.der -ndays 1 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP response: $!\n";

$t->run_daemon(\&http_daemon, port(8081), <<"EOF");
HTTP/1.1 404 Not Found
Connection: close
Content-Type: text/html

not found
EOF

$t->run_daemon(\&http_daemon, port(8083), <<"EOF" . $t->read_file('unknown.der'));
HTTP/1.1 200 OK
Connection: close
Content-Type: application/ocsp-response

EOF

$t->waitforsocket("127.0.0.1:" . port(8081));
$t->waitforsocket("127.0.0.1:" . port(8083));
$t->run()->plan(9);

my $refused = '\[error\] \S+ (\*\d+ )?recv\(\) failed \(111: .*?\)';
my $closed = '\[error\] \S+ (\*\d+ )?'
	. 'OCSP responder prematurely closed connection';
my $type = '\[error\] \S+ (\*\d+ )?'
	. 'OCSP responder sent invalid "Content-Type" header: "text/html"';

get($d, 8443);
like(logged($t, 8082), qr/$refused${\ context(8082)}$/m, 'ssl_ocsp, refused');
like(logged($t, 8082), qr/$closed${\ context(8082)}$/m, 'ssl_ocsp, closed');

get($d, 8444);
like(logged($t, 8081), qr/$type${\ context(8081)}$/m, 'ssl_ocsp, 404');

my $name = ", certificate: \"\Q$d\E/end.crt\"";

get($d, 8445);
like(logged($t, 8082, 'certificate: '), qr/$refused${\ context(8082)}$name$/m,
	'ssl_stapling, refused');
like(logged($t, 8082, 'certificate: '), qr/$closed${\ context(8082)}$name$/m,
	'ssl_stapling, closed');

get($d, 8446);
like(logged($t, 8081, 'certificate: '), qr/$type${\ context(8081)}$name$/m,
	'ssl_stapling, 404');

my $r = get($d, 8447);
like($r, qr!^HTTP/1.1 400 .*^X-Verify: FAILED:certificate status unknown\r$!ms,
	'ssl_ocsp, unknown');
like($r, qr/The SSL certificate error/, 'ssl_ocsp, unknown, page');

my $unknown = '\[error\] \S+ (\*\d+ )?'
	. 'certificate status "unknown" in the OCSP response';

get($d, 8448);
like(logged($t, 8083, 'certificate: '), qr/$unknown${\ context(8083)}$name$/m,
	'ssl_stapling, unknown');

sub context {
	my ($port) = @_;
	return ' while requesting certificate status, responder: 127\.0\.0\.1,'
		. ' peer: 127\.0\.0\.1:' . port($port);
}

sub logged {
	my ($t, $port, $also) = @_;
	my $peer = 'peer: 127.0.0.1:' . port($port);
	$also = '' unless defined $also;
	my @lines;

	for (1 .. 50) {
		@lines = grep { /\Q$peer\E.*\Q$also\E/ }
			split /\n/, $t->read_file('error.log');
		last if @lines;
		select undef, undef, undef, 0.1;
	}

	return join "\n", @lines;
}

sub get {
	my ($d, $port) = @_;
	my $s = http(
		"GET / HTTP/1.0\nHost: localhost\n\n",
		start => 1, PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_ocsp_mode => IO::Socket::SSL::SSL_OCSP_TRY_STAPLE(),
		SSL_cert_file => "$d/end.crt",
		SSL_key_file => "$d/end.key"
	) || return '';
	return http_end($s);
}

sub http_daemon {
	my ($port, $answer) = @_;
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

		while (<$client>) {
			last if (/^\x0d?\x0a?$/);
		}

		print $client $answer;
		close $client;
	}
}
