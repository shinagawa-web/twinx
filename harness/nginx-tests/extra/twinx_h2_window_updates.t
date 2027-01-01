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

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(2);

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
    }
}

EOF

my $size = 24 << 20;
my $step = 64;

$t->write_file('big', 'x' x $size);
$t->run();

local $SIG{PIPE} = 'IGNORE';

# a download whose client gives back both windows in small steps

my ($body, $updates) = download();
is($body, $size, 'body with small window updates');
cmp_ok($updates, '>', 9 << 20, 'bytes of window updates');

sub download {
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect: $!\n";
	$s->blocking(0);

	my $both = join '', map { frame(8, 0, $_, pack('N', $step)) } 1, 0;
	my $out = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		. frame(4, 0, 0, pack('nN', 4, 1 << 20))
		. frame(8, 0, 0, pack('N', (1 << 20) - 65535))
		. frame(1, 5, 1, "\x82\x86\x04\x04/big\x01\x09localhost");
	my ($buf, $body, $updates, $due, $end) = ('', 0, 0, 0, 0);

	while (!$end) {
		my ($read, $write) = IO::Select->select(IO::Select->new($s),
			length $out ? IO::Select->new($s) : undef, undef, 5);
		last unless $read;

		if (@$write) {
			my $n = syswrite($s, $out, 65536);
			last unless defined $n || $!{EAGAIN};
			substr($out, 0, $n || 0) = '';
		}

		next unless @$read;
		my $n = sysread($s, $buf, 1 << 20, length $buf);
		next if !defined $n && $!{EAGAIN};
		last unless $n;

		my $at = 0;
		while (length($buf) - $at >= 9) {
			my ($high, $low, $type, $flags) = unpack("x${at}CnCC", $buf);
			my $len = $high << 16 | $low;
			last if length($buf) - $at < 9 + $len;
			$at += 9 + $len;

			next unless $type == 0;
			($body, $due) = ($body + $len, $due + $len);
			$end = 1 if $flags & 1;
		}
		substr($buf, 0, $at) = '';

		my $steps = int($due / $step);
		$due -= $steps * $step;
		$updates += $steps * length $both;
		$out .= $both x $steps;
	}

	return ($body, $updates);
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, $sid) . $payload;
}
