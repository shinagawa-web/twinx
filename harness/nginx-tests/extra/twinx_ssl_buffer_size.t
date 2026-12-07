#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# ssl_buffer_size sizes the TLS records of a response: nginx gathers at most
# that many bytes before each SSL_write, so no record carries more plaintext.
# A plain TCP relay in front of the server keeps what the server sends, and
# the TLS 1.2 record headers in it give the length of each application_data
# record (in TLS 1.3 the handshake is in such records too).

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl')->plan(5);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.2;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_buffer_size 1k;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;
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
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));
$t->waitforsocket('127.0.0.1:' . port(8082));

###############################################################################

# A TLS 1.2 AES-GCM record adds 24 bytes to its plaintext: an 8-byte nonce
# and a 16-byte tag; the limit leaves room for any suite.

my $overhead = 64;

like(get(8081), qr/200 OK.*x{8192}$/s, 'response');

my @small = records("$d/small.bin");
cmp_ok(scalar @small, '>=', 8, 'several records with 1k')
	or diag("records: @small");
cmp_ok(max(@small), '<=', 1024 + $overhead, 'records of at most 1k')
	or diag("records: @small");

like(get(8082), qr/200 OK.*x{8192}$/s, 'response default');

my @default = records("$d/default.bin");
cmp_ok(max(@default), '>', 1024 + $overhead, 'larger records by default')
	or diag("records: @default");

###############################################################################

sub get {
	my ($port) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => 'TLSv1_2',
		SSL_cipher_list => 'ECDHE-RSA-AES128-GCM-SHA256',
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http_get('/f.html', socket => $s);
}

# The lengths of the application_data records (content type 23) in what the
# server sent.

sub records {
	my ($file) = @_;
	open my $fh, '<', $file or return ();
	binmode $fh;
	local $/;
	my $data = <$fh>;
	close $fh;

	my @lengths;
	while (length($data) >= 5) {
		my ($type, $version, $length) = unpack('Cnn', $data);
		push @lengths, $length if $type == 23;
		substr($data, 0, 5 + $length) = '';
	}
	return @lengths;
}

sub max {
	my $max = 0;
	$max = $_ > $max ? $_ : $max for @_;
	return $max;
}

###############################################################################

# Relays each connection to the server, one at a time, and keeps what the
# server sent in the file. The file is written before the client's side is
# closed, so it is there when the client has read the whole response.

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

###############################################################################
