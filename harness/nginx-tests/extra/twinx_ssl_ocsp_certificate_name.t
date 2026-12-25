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

        resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;
    }
}

END

my $d = $t->testdir();
my $p = port(8081);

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
x509_extensions = leaf

[ leaf ]
authorityInfoAccess = OCSP;URI:http://ocsp.example.com:$p/ocsp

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

$t->run_daemon(\&http_daemon, $d, $p);
$t->run_daemon(\&dns_daemon, $t, port(8982));
$t->waitforsocket("127.0.0.1:$p");
$t->waitforfile("$d/dns.ready");
$t->run()->plan(6);

my $r = get($d, 8444);

like($r, qr/ 400 Bad.*^X-Verify: FAILED:certificate status request failed\r$/ms,
	'no resolver, client refused');
is(asked($t, $p), '', 'no resolver, not asked');
like($t->read_file('error.log'), qr/\[error\] .*no resolver defined to resolve ocsp\.example\.com while requesting certificate status, responder: ocsp\.example\.com/,
	'no resolver, logged');

like(get($d, 8443), qr/^X-Verify: SUCCESS\r$/m, 'resolver, client verified');
like(asked($t, $p), qr!^GET /ocsp/\S+ HTTP/1\.0\r$!m, 'resolver, asked');
like(asked($t, $p), qr/^Host: ocsp\.example\.com\r$/m, 'resolver, host');

sub asked {
	my ($t, $port) = @_;
	my $file = "asked.$port";
	return -e $t->testdir() . "/$file" ? $t->read_file($file) : '';
}

sub get {
	my ($d, $port) = @_;
	my $s = http(
		"GET / HTTP/1.0\nHost: localhost\n\n",
		start => 1, PeerAddr => '127.0.0.1:' . port($port),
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

sub dns_daemon {
	my ($t, $port) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'udp',
		LocalAddr => "127.0.0.1:$port"
	)
		or die "Can't create listening socket: $!\n";

	$t->write_file('dns.ready', '');

	while (1) {
		$s->recv(my $query, 65536);
		my $name = unpack('x12 Z*', $query);
		my $question = substr($query, 12, length($name) + 5);
		my $type = unpack('n', substr($question, -4));
		my $known = $name eq "\4ocsp\7example\3com" && $type == 1;

		$s->send(substr($query, 0, 2)
			. pack('n5', 0x8180, 1, $known ? 1 : 0, 0, 0) . $question
			. ($known ? pack('n3Nn', 0xc00c, 1, 1, 3600, 4)
				. pack('C4', 127, 0, 0, 1) : ''));
	}
}
