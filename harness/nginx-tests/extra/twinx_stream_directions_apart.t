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

my $t = Test::Nginx->new()->has(qw/stream/)->plan(4);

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
my $data = join '', map { sprintf '%07d,', $_ } 1 .. $size / 8;
my $twice = join '', map { $_ x 2 } unpack '(a8)*', $data;

for (['client reads all along', 0], ['client reads after a second', 1]) {
	my ($name, $pause) = @$_;
	my $got = exchange(port(8080), $pause);
	is(length $got, 2 * $size, $name);
	ok($got eq $twice, "$name - data");
}

sub exchange {
	my ($port, $pause) = @_;

	my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port")
		or die "Can't connect: $!\n";
	$s->blocking(0);

	my ($got, $sent, $start) = ('', 0, time());

	while (length $got < 2 * $size && time() - $start < 15) {
		my $in = time() - $start >= $pause ? IO::Select->new($s) : undef;
		my $out = $sent < $size ? IO::Select->new($s) : undef;
		my ($r, $w) = IO::Select->select($in, $out, undef, 0.1);

		if ($w && @$w) {
			$sent += syswrite($s, $data, 65536, $sent) || 0;
		}

		if ($r && @$r) {
			my $n = sysread($s, $got, 65536, length $got);
			last if defined $n && $n == 0;
		}
	}

	return $got;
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
		my $buf = '';
		while (sysread($client, $buf, 16384, length $buf)) {
			my $whole = substr $buf, 0, length($buf) & ~7, '';
			my $out = join '', map { $_ x 2 } unpack '(a8)*', $whole;
			while (length $out) {
				my $n = syswrite($client, $out) or last;
				substr($out, 0, $n) = '';
			}
		}
		close $client;
	}
}
