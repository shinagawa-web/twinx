#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_RCVBUF /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/);

plan(skip_all => 'no /proc') unless -r "/proc/$$/status";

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
        client_body_timeout 60s;

        location / {
        }

        location /pid {
            return 200 "pid $pid.";
        }

        location /buffered {
            proxy_pass http://127.0.0.1:8081;
        }

        location /unbuffered {
            proxy_request_buffering off;
            proxy_pass http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 taken;
        }
    }
}

EOF

$t->write_file('big', 'x' x (4 << 20));
$t->run()->plan(6);

local $SIG{PIPE} = 'IGNORE';

my $silent = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8082),
	Listen => 5
)
	or die "Can't listen: $!\n";

my ($pid) = http_get('/pid') =~ /pid (\d+)\./;

my $frames = 200000;

# small DATA frames that come while the answer to another request waits

my ($s, $grown) = upload('/buffered', 2 * $frames, $frames);
cmp_ok($grown, '<', 8192, 'buffered body, memory in kB');

my $got = frames($s, pack('CnCCN', 0, 0, 0, 1, 1));
is($got->{status}, 200, 'buffered body, answer');
is($got->{big}, 4 << 20, 'buffered body, other answer');

# more of them than content-length says, for a body that is not buffered

($s, $grown) = upload('/unbuffered', 1, $frames);
cmp_ok($grown, '<', 8192, 'body longer than declared, memory in kB');

$got = frames($s, '');
cmp_ok($got->{updates}, '<', 10000, 'body longer than declared, windows');
is($got->{reset}, 3, 'body longer than declared, flow control error');

sub upload {
	my ($uri, $length, $count) = @_;

	my $s = Test::Nginx::HTTP2->new(undef, pure => 1);
	my $socket = $s->{socket};
	setsockopt($socket, SOL_SOCKET, SO_RCVBUF, 65536);

	$s->h2_window(2 ** 30);
	$s->h2_settings(1, ());
	$s->raw_write(pack('CnCCNnN', 0, 6, 4, 0, 0, 4, 2 ** 30));
	$s->new_stream({ body_more => 1, headers => [
		{ name => ':method', value => 'POST', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => $uri, mode => 1 },
		{ name => ':authority', value => 'localhost', mode => 1 },
		{ name => 'content-length', value => $length, mode => 1 }]});
	sleep 0.3;
	$s->new_stream({ path => '/big' });
	sleep 0.3;

	my $before = memory();
	my $left = pack('CnCCN', 0, 2, 0, 0, 1) . 'aa';
	$left x= $count;
	my $at = 0;
	$socket->blocking(0);

	while ($at < length $left) {
		last unless IO::Select->new($socket)->can_write(5);
		my $n = syswrite($socket, $left, 65536, $at);
		next if !defined $n && $!{EAGAIN};
		last unless $n;
		$at += $n;
	}

	my $most = 0;

	for (1 .. 10) {
		sleep 0.1;
		my $now = memory();
		$most = $now if $now > $most;
	}

	return ($s, $at < length $left ? "not read after $at" : $most - $before);
}

sub frames {
	my ($s, $last) = @_;

	my $socket = $s->{socket};
	my ($buf, %got) = ('', big => 0, updates => 0);

	$socket->blocking(1);
	syswrite($socket, $last) if length $last;

	while (IO::Select->new($socket)->can_read(2)) {
		last unless sysread($socket, $buf, 1 << 20, length $buf);

		my $at = 0;
		while (length($buf) - $at >= 9) {
			my ($high, $low, $kind, $flags, $sid)
				= unpack("x${at}CnCCN", $buf);
			my $size = $high << 16 | $low;
			last if length($buf) - $at < 9 + $size;
			my $payload = substr($buf, $at + 9, $size);
			$at += 9 + $size;

			$got{big} += $size if $kind == 0 && $sid == 3;
			$got{status} = ord($payload) == 0x88 ? 200 : 'other'
				if $kind == 1 && $sid == 1;
			$got{reset} = unpack('N', $payload) if $kind == 3 && $sid == 1;
			$got{updates}++ if $kind == 8 && $sid == 1;
		}
		substr($buf, 0, $at) = '';
	}

	return \%got;
}

sub memory {
	open my $status, '<', "/proc/$pid/status" or return 0;
	my ($rss) = map { /^VmRSS:\s+(\d+) kB/ ? $1 : () } <$status>;
	return $rss;
}
