#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use Socket qw/ :DEFAULT IPPROTO_TCP TCP_NODELAY /;
use Time::HiRes qw/ time sleep /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    keepalive_timeout 3s;

    server {
        listen       127.0.0.1:8080 sndbuf=4k;
        server_name  localhost;

        http2 on;

        location / {
            root %%TESTDIR%%;
        }
    }
}

EOC

my @sizes = (12000, 16000);

$t->write_file("f$_", 'x' x $_) for @sizes;
$t->run()->plan(2 * @sizes);

my @clients = map { ask($_) } @sizes;

sleep 0.4;
kill 'HUP', $t->read_file('nginx.pid');
sleep 0.4;

for my $i (0 .. $#sizes) {
	my ($body, $goaway) = answer($clients[$i], $sizes[$i], 1.5);
	is($body, $sizes[$i], "body of $sizes[$i] bytes");
	ok($goaway, "GOAWAY after the write of $sizes[$i] bytes");
}

sub ask {
	my ($size) = @_;

	socket(my $s, PF_INET, SOCK_STREAM, 0) or die "socket: $!";
	setsockopt($s, SOL_SOCKET, SO_RCVBUF, 2048) or die "setsockopt: $!";
	connect($s, sockaddr_in(port(8080), inet_aton('127.0.0.1')))
		or die "connect: $!";
	setsockopt($s, IPPROTO_TCP, TCP_NODELAY, 1);

	my $block = "\x82\x86\x04" . pack('C/a*', "/f$size")
		. "\x01\x09localhost";
	syswrite($s, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		. frame(4, 0, 0, pack('nN', 4, 1000000))
		. frame(8, 0, 0, pack('N', 1000000))
		. frame(1, 5, 1, $block));

	return $s;
}

sub answer {
	my ($s, $size, $wait) = @_;
	my $end = time() + $wait;
	my ($buf, $body, $goaway) = ('', 0, 0);

	while (!($goaway && $body == $size) && (my $left = $end - time()) > 0) {
		vec(my $r = '', fileno($s), 1) = 1;
		select($r, undef, undef, $left) or last;
		sysread($s, $buf, 65536, length $buf) or last;

		while (length $buf >= 9) {
			my ($high, $low, $type) = unpack('CnC', $buf);
			my $len = $high * 65536 + $low;
			last if length $buf < 9 + $len;
			$body += $len if $type == 0;
			$goaway = 1 if $type == 7;
			substr($buf, 0, 9 + $len) = '';
		}
	}

	return ($body, $goaway);
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, $sid) . $payload;
}
