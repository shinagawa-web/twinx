#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::INET;
use IO::Socket::UNIX;
use Time::HiRes qw/ time sleep /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

$SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/stream unix/)->plan(3);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    proxy_timeout  3s;

    server {
        listen      127.0.0.1:8080;
        proxy_pass  unix:%%TESTDIR%%/late.sock;
    }

    server {
        listen      127.0.0.1:8081;
        proxy_pass  unix:%%TESTDIR%%/never.sock;
    }
}

EOF

my $dir = $t->testdir();
my $chunk = 'x' x 16384;
my $fits = fits("$dir/fits.sock", $chunk);
my $size = ($fits + 1) * length($chunk);

$t->run_daemon(\&target_daemon, "$dir/late.sock", 4, $size);
$t->run_daemon(\&target_daemon, "$dir/never.sock", 60, $size);
$t->waitforfile("$dir/late.sock");
$t->waitforfile("$dir/never.sock");
$t->run();

my ($got) = session(port(8080), $chunk, $fits);
is($got, $size, 'write after most of the timeout has the whole timeout');

($got, my $secs) = session(port(8081), $chunk, $fits);
is($got, '', 'target that never reads ends the session');
ok($secs > 2.5 && $secs < 6, 'after the timeout') or diag("$secs s");

sub fits {
	my ($path, $chunk) = @_;

	my $l = IO::Socket::UNIX->new(Local => $path, Listen => 1)
		or die "Can't create listening socket: $!\n";
	my $s = IO::Socket::UNIX->new(Peer => $path)
		or die "Can't connect: $!\n";
	$s->blocking(0);

	my $n = 0;
	$n++ while (syswrite($s, $chunk) || 0) == length($chunk);
	return $n;
}

sub session {
	my ($port, $chunk, $fits) = @_;

	my $s = IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port")
		or die "Can't connect: $!\n";

	for (1 .. $fits) {
		syswrite($s, $chunk);
		sleep(0.02);
	}

	sleep(2);

	my ($got, $start) = ('', time());
	syswrite($s, $chunk);
	sysread($s, $got, 64) if IO::Select->new($s)->can_read(10);

	return ($got, time() - $start);
}

sub target_daemon {
	my ($path, $pause, $size) = @_;

	my $server = IO::Socket::UNIX->new(Local => $path, Listen => 5)
		or die "Can't create listening socket: $!\n";

	while (my $client = $server->accept()) {
		sleep($pause);

		my $n = 0;
		while ($n < $size) {
			$n += sysread($client, my $buf, 65536) || last;
		}

		syswrite($client, $n);
		close $client;
	}
}
