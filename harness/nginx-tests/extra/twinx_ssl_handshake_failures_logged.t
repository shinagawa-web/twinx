#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Socket qw/SOL_SOCKET SO_LINGER/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    client_header_timeout 1s;

    server {
        listen       127.0.0.1:8443 ssl;
        http2        on;
        ssl_protocols TLSv1.3;
        return 200;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        ssl_reject_handshake on;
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

$t->run()->plan(9);

my $hello = "\x16\x03\x01\x02\x00\x01\x00";
my $failed = qr/SSL_do_handshake\(\) failed \(SSL: \S.*\)/;
my $closed = 'peer closed connection in SSL handshake';

is(logged($t, sub { client(8443, '') }), '', 'handshake that succeeds');
like(logged($t, sub { client(8443, '-tls1_2') }), line(8443, $failed),
	'version not allowed');
like(logged($t, sub { raw(8443, "\x16\x03\x01\x00\x05hello", 1) }),
	line(8443, $failed), 'no TLS in the record');
like(logged($t, sub { client(8443, '-verify_return_error -verify 1') }),
	line(8443, $failed), 'certificate refused by the client');
like(logged($t, sub { raw(8443, '', 0) }),
	line(8443, 'client closed connection'), 'closed at once');
like(logged($t, sub { raw(8443, $hello, 0) }), line(8443, $closed),
	'closed in the hello');
like(logged($t, sub { raw(8443, $hello, 0, 1) }),
	line(8443, qr/$closed \(104: Connection reset by peer\)/),
	'reset in the hello');
like(logged($t, sub { raw(8443, $hello, 1) }),
	line(8443, qr/client timed out \(110: Connection timed out\)/),
	'timeout in the hello');
like(logged($t, sub { client(8444, '') }),
	line(8444, 'handshake rejected'), 'ssl_reject_handshake');

sub line {
	my ($port, $text) = @_;
	$port = port($port);
	return qr/^\S+ \S+ \[info\] \d+#\d+: \*\d+ $text while SSL handshaking, client: 127\.0\.0\.1, server: 127\.0\.0\.1:$port$/;
}

sub logged {
	my ($t, $act) = @_;
	my $from = length $t->read_file('error.log');
	$act->();
	select undef, undef, undef, 0.3;
	return join "\n", grep { /SSL handshak|closed connection while/ }
		grep { !/\[debug\]/ }
		split /\n/, substr($t->read_file('error.log'), $from);
}

sub client {
	my ($port, $args) = @_;
	$port = port($port);
	my $in = 'GET / HTTP/1.0\r\n\r\n';
	return scalar qx{printf '$in' | timeout 5 openssl s_client -connect 127.0.0.1:$port -servername localhost -ign_eof $args 2>&1};
}

sub raw {
	my ($port, $bytes, $wait, $reset) = @_;
	my $s = IO::Socket::INET->new('127.0.0.1:' . port($port))
		or die "Can't connect to nginx: $!\n";
	$s->syswrite($bytes) if length $bytes;
	if ($wait) {
		local $SIG{ALRM} = sub { die "timeout\n" };
		eval { alarm(4); $s->sysread(my $b, 1000); alarm(0); };
		alarm(0);
	} else {
		select undef, undef, undef, 0.2;
	}
	setsockopt($s, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0)) if $reset;
	close $s;
}
