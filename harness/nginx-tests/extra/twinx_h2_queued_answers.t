#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Poll qw/ POLLHUP POLLERR /;
use Socket qw/ SOL_SOCKET SO_RCVBUF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 sndbuf=32k;
        server_name  localhost;

        http2 on;
        send_timeout 60s;

        location / {
        }
    }
}

EOF

$t->write_file('big', 'x' x (1 << 20));
$t->run();

local $SIG{PIPE} = 'IGNORE';

my $ping = pack('CnCCN', 0, 8, 6, 0, 0) . 'SEE-THIS';
my $settings = pack('CnCCN', 0, 0, 4, 0, 0);

is(answers($ping, 9000), 9000, 'PING, answers below the limit');
is(answers($ping, 60000), 'closed', 'PING, answers above the limit');
is(answers($settings, 9000), 9000, 'SETTINGS, answers below the limit');
is(answers($settings, 60000), 'closed', 'SETTINGS, answers above the limit');

sub answers {
	my ($frame, $count) = @_;

	my $s = Test::Nginx::HTTP2->new(undef, pure => 1);
	my $socket = $s->{socket};
	setsockopt($socket, SOL_SOCKET, SO_RCVBUF, 65536);

	$s->h2_window(2 ** 30);
	$s->h2_settings(1, ());
	$s->raw_write(pack('CnCCNnN', 0, 6, 4, 0, 0, 4, 2 ** 30));
	$s->new_stream({ path => '/big' });
	IO::Select->new($socket)->can_read(5);

	my $left = $frame x $count;
	$socket->blocking(0);

	while (length $left) {
		return 'not read' unless IO::Select->new($socket)->can_write(5);
		my $n = syswrite($socket, $left, 16384);
		next if !defined $n && $!{EAGAIN};
		return 'closed' unless $n;
		substr($left, 0, $n) = '';
	}

	my $poll = IO::Poll->new();
	$poll->mask($socket => POLLHUP | POLLERR);
	return $poll->poll(5) > 0 ? 'closed' : 'open' if $count > 10000;

	my ($type, $got, $buf) = (unpack('x3C', $frame), 0, '');
	my $wanted = $count + ($type == 4);

	while ($got < $wanted && IO::Select->new($socket)->can_read(5)) {
		my $n = sysread($socket, $buf, 1 << 20, length $buf);
		next if !defined $n && $!{EAGAIN};
		return "closed after $got" unless $n;

		my $at = 0;
		while (length($buf) - $at >= 9) {
			my ($high, $low, $kind, $flags) = unpack("x${at}CnCC", $buf);
			my $size = 9 + ($high << 16 | $low);
			last if length($buf) - $at < $size;
			$got++ if $kind == $type && $flags == 1;
			$at += $size;
		}
		substr($buf, 0, $at) = '';
	}

	return $got - ($type == 4);
}
