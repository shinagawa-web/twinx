#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

eval { defined &Net::SSLeay::set_tlsext_status_type or die; };
plan(skip_all => 'Net::SSLeay too old') if $@;
eval { defined &IO::Socket::SSL::SSL_OCSP_TRY_STAPLE or die; };
plan(skip_all => 'IO::Socket::SSL too old') if $@;

plan(skip_all => 'no OCSP stapling')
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

    ssl_stapling on;
    ssl_trusted_certificate root.crt;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        resolver 127.0.0.1:%%PORT_8983_UDP%% ipv6=off;
    }

    server {
        listen       127.0.0.1:8445 ssl;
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
authorityInfoAccess = OCSP;URI:http://localhost:$p/ocsp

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

system("openssl ocsp -issuer $d/root.crt -cert $d/end.crt "
	. "-reqout $d/req.der >>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP request: $!\n";

system("openssl ocsp -index $d/certindex -CA $d/root.crt "
	. "-rsigner $d/root.crt -rkey $d/root.key "
	. "-reqin $d/req.der -respout $d/resp.der -ndays 1 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create OCSP response: $!\n";

$t->run_daemon(\&http_daemon, $d, '127.0.0.1', $p);
$t->run_daemon(\&http_daemon, $d, '127.0.0.2', $p);
$t->run_daemon(\&dns_daemon, $t, port(8982), 1);
$t->run_daemon(\&dns_daemon, $t, port(8983), 0);
$t->waitforsocket("127.0.0.1:$p");
$t->waitforsocket("127.0.0.2:$p");
$t->waitforfile("$d/dns." . port($_)) foreach (8982, 8983);
$t->run()->plan(9);

my $about = qr/while requesting certificate status, responder: localhost, certificate: "[^"]*end\.crt"/;

is(staple(8443), 0, 'resolver, first handshake without a staple');
is(stapled(8443), 1, 'resolver, stapled');
like(asked($t, '127.0.0.2'), qr!^GET /ocsp/\S+ HTTP/1\.0\r\nHost: localhost\r$!m,
	'resolver, address of the resolver asked');
is(asked($t, '127.0.0.1'), '', 'resolver, address of the start not asked');

staple(8444);
like(logged($t, 'could not be resolved'),
	qr/\[error\] .*localhost could not be resolved \(3: Host not found\) $about/,
	'not resolved, logged');
is(staple(8444), 0, 'not resolved, no staple');

staple(8445);
is(stapled(8445), 1, 'no resolver, stapled');
like(asked($t, '127.0.0.1'), qr/^Host: localhost\r$/m,
	'no resolver, address of the start asked');
like($t->read_file('error.log'),
	qr/\[warn\] .*no resolver defined to resolve localhost $about/,
	'no resolver, logged');

sub asked {
	my ($t, $addr) = @_;
	my $file = "asked.$addr";
	return -e $t->testdir() . "/$file" ? $t->read_file($file) : '';
}

sub logged {
	my ($t, $text) = @_;
	for (1 .. 50) {
		last if $t->read_file('error.log') =~ /$text/;
		select undef, undef, undef, 0.1;
	}
	return $t->read_file('error.log');
}

sub stapled {
	my ($port) = @_;
	for (1 .. 50) {
		return 1 if staple($port);
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub staple {
	my ($port) = @_;
	my $found = 0;
	my $s = http_get(
		'/', start => 1, PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_ocsp_staple_callback => sub { $found = 1 if $_[1]; return 1 },
		SSL_ocsp_mode => IO::Socket::SSL::SSL_OCSP_TRY_STAPLE()
	);
	return $s ? $found : 'no connection';
}

sub http_daemon {
	my ($d, $addr, $port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => "$addr:$port",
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

		open my $c, '>>', "$d/asked.$addr" or die "Can't open: $!";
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
	my ($t, $port, $resolves) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'udp',
		LocalAddr => "127.0.0.1:$port"
	)
		or die "Can't create listening socket: $!\n";

	$t->write_file("dns.$port", '');

	while (1) {
		$s->recv(my $query, 65536);
		my $name = unpack('x12 Z*', $query);
		my $question = substr($query, 12, length($name) + 5);
		my $type = unpack('n', substr($question, -4));
		my $known = $resolves && $name eq "\11localhost" && $type == 1;

		$s->send(substr($query, 0, 2)
			. pack('n5', $resolves ? 0x8180 : 0x8183, 1, $known ? 1 : 0, 0, 0) . $question
			. ($known ? pack('n3Nn', 0xc00c, 1, 1, 3600, 4)
				. pack('C4', 127, 0, 0, 2) : ''));
	}
}
