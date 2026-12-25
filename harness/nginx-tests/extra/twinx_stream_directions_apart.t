#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_RCVBUF SO_SNDBUF /;
use Time::HiRes qw/ time /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

$SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/stream/)->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen      127.0.0.1:8080;
        proxy_pass  127.0.0.1:8081;
    }
}

EOF

$t->run_daemon(\&twice_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my $size = 12 * 1024 * 1024;

is(exchange(port(8080), $size, 0), 2 * $size, 'client reads all along');
is(exchange(port(8080), $size, 1), 2 * $size, 'client reads after a second');

sub exchange {
	my ($port, $size, $pause) = @_;

	my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port")
		or die "Can't connect: $!\n";
	$s->blocking(0);

	my $data = 'x' x $size;
	my ($sent, $read, $start) = (0, 0, time());

	while ($read < 2 * $size && time() - $start < 15) {
		my $in = time() - $start >= $pause ? IO::Select->new($s) : undef;
		my $out = $sent < $size ? IO::Select->new($s) : undef;
		my ($r, $w) = IO::Select->select($in, $out, undef, 0.1);

		if ($w && @$w) {
			$sent += syswrite($s, $data, 65536, $sent) || 0;
		}

		if ($r && @$r) {
			my $n = sysread($s, my $buf, 65536);
			last if defined $n && $n == 0;
			$read += $n || 0;
		}
	}

	return $read;
}

sub twice_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	setsockopt($server, SOL_SOCKET, $_, 32768) for SO_RCVBUF, SO_SNDBUF;

	while (my $client = $server->accept()) {
		while (sysread($client, my $buf, 16384)) {
			my $out = $buf x 2;
			while (length $out) {
				my $n = syswrite($client, $out) or last;
				substr($out, 0, $n) = '';
			}
		}
		close $client;
	}
}
