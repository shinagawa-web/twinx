#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl')->plan(13);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_protocols TLSv1.2;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_buffer_size 1k;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  sni;

        ssl_buffer_size 1k;
    }

    server {
        listen       127.0.0.1:8446 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_buffer_size 256;
    }
}

EOF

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
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->write_file('f.html', 'x' x 8192);

$t->run_daemon(\&relay_daemon, port(8081), port(8443), "$d/small.bin");
$t->run_daemon(\&relay_daemon, port(8082), port(8444), "$d/default.bin");
$t->run_daemon(\&relay_daemon, port(8083), port(8445), "$d/sni.bin");
$t->run_daemon(\&relay_daemon, port(8084), port(8445), "$d/nosni.bin");
$t->run_daemon(\&relay_daemon, port(8085), port(8446), "$d/tiny.bin");
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));
$t->waitforsocket('127.0.0.1:' . port(8082));
$t->waitforsocket('127.0.0.1:' . port(8083));
$t->waitforsocket('127.0.0.1:' . port(8084));
$t->waitforsocket('127.0.0.1:' . port(8085));

my $overhead = 64;

like(get(8081), qr/200 OK.*x{8192}$/s, 'response');

my @small = records($t, "$d/small.bin");
cmp_ok(scalar @small, '>=', 8, 'several records with 1k')
	or diag("records: @small");
cmp_ok(max(@small), '<=', 1024 + $overhead, 'records of at most 1k')
	or diag("records: @small");

like(get(8082), qr/200 OK.*x{8192}$/s, 'response default');

my @default = records($t, "$d/default.bin");
cmp_ok(max(@default), '>', 1024 + $overhead, 'larger records by default')
	or diag("records: @default");

like(get(8083, 'sni'), qr/200 OK.*x{8192}$/s, 'response sni');

my @sni = records($t, "$d/sni.bin");
cmp_ok(scalar @sni, '>=', 8, 'several records of the sni server')
	or diag("records: @sni");
cmp_ok(max(@sni), '<=', 1024 + $overhead,
	'records of the sni server without a certificate')
	or diag("records: @sni");

like(get(8084), qr/200 OK.*x{8192}$/s, 'response no sni');

my @nosni = records($t, "$d/nosni.bin");
cmp_ok(max(@nosni), '>', 1024 + $overhead, 'larger records without sni')
	or diag("records: @nosni");

like(get(8085), qr/200 OK.*x{8192}$/s, 'response 256');

my @handshake = records($t, "$d/tiny.bin", 22);
cmp_ok(max(@handshake), '>', 256, 'handshake record larger than 256')
	or diag("records: @handshake");

my @tiny = records($t, "$d/tiny.bin");
cmp_ok(max(@tiny), '<=', 256 + $overhead, 'data records of at most 256')
	or diag("records: @tiny");

sub get {
	my ($port, $name) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		$name ? (SSL_hostname => $name) : (),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => 'TLSv1_2',
		SSL_cipher_list => 'ECDHE-RSA-AES128-GCM-SHA256',
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http_get('/f.html', socket => $s);
}

sub records {
	my ($t, $file, $want) = @_;
	$want //= 23;
	$t->waitforfile($file);
	open my $fh, '<', $file or return ();
	binmode $fh;
	local $/;
	my $data = <$fh>;
	close $fh;

	my @lengths;
	while (length($data) >= 5) {
		my ($type, $version, $length) = unpack('Cnn', $data);
		push @lengths, $length if $type == $want;
		substr($data, 0, 5 + $length) = '';
	}
	return @lengths;
}

sub max {
	my $max = 0;
	$max = $_ > $max ? $_ : $max for @_;
	return $max;
}

sub relay_daemon {
	my ($port, $to, $file) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $peer = IO::Socket::INET->new(
			Proto => 'tcp',
			PeerAddr => "127.0.0.1:$to"
		);

		unless ($peer) {
			close $client;
			next;
		}

		my ($sent, $select) = ('', IO::Select->new($client, $peer));

relay:
		while (my @ready = $select->can_read(10)) {
			for my $fh (@ready) {
				my $n = sysread($fh, my $buffer, 65536);
				last relay unless $n;

				if ($fh == $peer) {
					$sent .= $buffer;
					syswrite($client, $buffer);

				} else {
					syswrite($peer, $buffer);
				}
			}
		}

		if (length $sent) {
			open my $out, '>', "$file.tmp" or die "Can't write $file: $!\n";
			binmode $out;
			print $out $sent;
			close $out;
			rename "$file.tmp", $file;
		}

		close $peer;
		close $client;
	}
}
