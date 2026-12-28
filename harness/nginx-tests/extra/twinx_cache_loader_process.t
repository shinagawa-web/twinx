#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)
	->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
    }
}

END

$t->run()->plan(10);

my $master = $t->read_file('nginx.pid');
chomp $master;

my ($first) = started($t, 'cache loader', 1);
my ($manager) = started($t, 'cache manager', 1);
my @workers = started($t, 'worker', 2);

ok($first, 'start cache loader process in the error log');
is(join(' ', sort { $a <=> $b } children($master)),
	join(' ', sort { $a <=> $b } $first, $manager, @workers),
	'one more child than workers and cache manager');
ok(wait_for(5, sub { uid($_[0]) eq uid($_[1]) }, $first, $workers[0]),
	'user of the workers');

kill 'USR1', $first if $first;
ok(wait_for(5, \&logged, $t,
	qr/ $first#\d+: signal 10 \(SIGUSR1\) received from \d+, reopening logs/),
	'logs reopened');

kill 'HUP', $master;
my (undef, $second) = started($t, 'cache loader', 2);
ok($second, 'reload, a new cache loader');
ok(wait_for(10, \&logged, $t,
	qr/cache loader process $first exited with code 0/),
	'reload, the old one exited');
ok(wait_for(10, sub { children($_[0]) == 4 }, $master),
	'reload, as many children as before');

kill 'TERM', $second if $second;
ok(wait_for(10, \&logged, $t,
	qr/cache loader process $second exited with code 0/), 'killed');
select undef, undef, undef, 0.5;
is(scalar(children($master)), 3, 'killed, not started again');

kill 'HUP', $master;
my $third = (started($t, 'cache loader', 3))[2];

$t->stop();

like($t->read_file('error.log'),
	qr/cache loader process $third exited with code 0/,
	'quit, the cache loader exited');

sub wait_for {
	my ($seconds, $check, @args) = @_;

	for (1 .. $seconds * 20) {
		return 1 if $check->(@args);
		select undef, undef, undef, 0.05;
	}

	return 0;
}

sub logged {
	my ($t, $re) = @_;
	return $t->read_file('error.log') =~ $re;
}

sub started {
	my ($t, $name, $n) = @_;
	my @pids;

	wait_for(5, sub {
		@pids = $t->read_file('error.log') =~ /start $name process (\d+)/g;
		return @pids >= $n;
	});

	return map { $_ // 0 } @pids[0 .. $n - 1];
}

sub children {
	my ($master) = @_;
	open my $f, '<', "/proc/$master/task/$master/children" or return ();
	return split ' ', <$f> // '';
}

sub uid {
	my ($pid) = @_;
	open my $f, '<', "/proc/$pid/status" or return "none $pid";
	return (join('', <$f>) =~ /^Uid:\s+(.*)$/m)[0];
}
