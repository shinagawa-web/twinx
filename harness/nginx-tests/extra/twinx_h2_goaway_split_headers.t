#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ IPPROTO_TCP TCP_NODELAY /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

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
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;
        keepalive_requests 1;
    }
}

EOF

my $size = 5 << 20;

$t->write_file('five', 'x' x $size);
$t->run();

local $SIG{PIPE} = 'IGNORE';

# after a GOAWAY a HEADERS frame is skipped, also when it refers to a header
# field of another skipped one

for my $split (0, 1) {
	my $name = $split ? 'in two parts' : 'in one part';
	my ($body, $code) = download($split);
	is($body, $size, "running answer, skipped headers $name");
	is($code, 0, "goaway code, skipped headers $name");
}

sub download {
	my ($split) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect: $!\n";
	setsockopt($s, IPPROTO_TCP, TCP_NODELAY, 1);

	my $got = { buf => '', body => 0, code => 'none', end => 0 };

	syswrite($s, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		. frame(4, 0, 0, pack('nN', 4, 1000))
		. frame(1, 5, 1, pack('H*', '828704052f66697665010168')));
	receive($s, $got, sub { $got->{code} ne 'none' && $got->{body} >= 1000 });

	syswrite($s, frame(1, 5, 3, pack('H*', '8286840101684001780179')));

	my $last = frame(1, 5, 5, pack('H*', '828684010168bebe'));
	if ($split) {
		syswrite($s, substr($last, 0, -1));
		sleep 0.2;
		syswrite($s, substr($last, -1));
	} else {
		syswrite($s, $last);
	}

	syswrite($s, frame(8, 0, $_, pack('N', 10 << 20))) for 1, 0;
	receive($s, $got, sub { $got->{end} });

	return @$got{qw/ body code /};
}

sub receive {
	my ($s, $got, $enough) = @_;

	while (!$enough->() && IO::Select->new($s)->can_read(5)) {
		sysread($s, $got->{buf}, 65536, length $got->{buf}) or last;

		while (length $got->{buf} >= 9) {
			my ($high, $low, $type, $flags, $sid)
				= unpack('CnCCN', $got->{buf});
			my $len = $high << 16 | $low;
			last if length $got->{buf} < 9 + $len;
			my $payload = substr($got->{buf}, 9, $len);
			substr($got->{buf}, 0, 9 + $len) = '';

			$got->{code} = unpack('x4N', $payload) if $type == 7;
			next unless $type == 0 && $sid == 1;
			$got->{body} += $len;
			$got->{end} = 1 if $flags & 1;
		}
	}
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, $sid) . $payload;
}
