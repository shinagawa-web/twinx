#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(13);

my $conf = <<'END';

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    CACHE

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            LOCATION
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
    }
}

END

my $plain = $conf =~ s/CACHE|LOCATION//gr;
$conf =~ s!CACHE!proxy_cache_path %%TESTDIR%%/cache keys_zone=NAME:1m max_size=30k;!;
$conf =~ s!LOCATION!proxy_cache NAME; proxy_cache_valid any 1h;!;

$t->write_file_expand('nginx.conf', $conf);
$t->write_file("$_.html", 'x' x 10000) for 1 .. 5;
$t->run();

my $master = $t->read_file('nginx.pid');
chomp $master;

my ($first) = started($t, 'cache manager', 1);
my @workers = started($t, 'worker', 2);

ok($first, 'start cache manager process in the error log');
my %loader = map { $_ => 1 } started($t, 'cache loader', 0);
is(join(' ', sort(grep { !$loader{$_} } children($master))), join(' ', sort($first, @workers)),
	'one more child than workers');
is(uid($first), uid($workers[0]), 'user of the workers');

http_get("/$_.html") for 1 .. 5;
my $cache = $t->testdir() . '/cache';
ok(wait_for(15, sub { cached($_[0]) <= 2 }, $cache), 'max_size kept');

kill 'USR1', $first if $first;
ok(wait_for(5, \&logged, $t,
	qr/ $first#\d+: signal 10 \(SIGUSR1\) received from \d+, reopening logs/),
	'logs reopened');

kill 'HUP', $master;
my (undef, $second) = started($t, 'cache manager', 2);
ok($second, 'reload, a new cache manager');
ok(wait_for(10, \&logged, $t,
	qr/cache manager process $first exited with code 0/),
	'reload, the old one exited');

kill 'TERM', $second if $second;
my (undef, undef, $third) = started($t, 'cache manager', 3);
ok($third, 'ended, started again');

$t->write_file_expand('nginx.conf', $plain);
kill 'HUP', $master;
ok(wait_for(10, \&logged, $t,
	qr/cache manager process $third exited with code 0/),
	'reload without a cache, the cache manager exited');
ok(wait_for(10, sub { children($_[0]) == 2 }, $master),
	'reload without a cache, only workers');
is(scalar(started($t, 'cache manager', 3)), 3,
	'reload without a cache, no cache manager started');

$t->write_file_expand('nginx.conf', $conf);
kill 'HUP', $master;
my $fourth = (started($t, 'cache manager', 4))[3];
ok($fourth, 'reload with a cache, a cache manager again');

$t->stop();

like($t->read_file('error.log'),
	qr/cache manager process $fourth exited with code 0/,
	'quit, the cache manager exited');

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

	return map { $_ // 0 } @pids[0 .. (@pids > $n ? $#pids : $n - 1)];
}

sub children {
	my ($master) = @_;
	open my $f, '<', "/proc/$master/task/$master/children" or return ();
	return split ' ', <$f> // '';
}

sub uid {
	my ($pid) = @_;
	open my $f, '<', "/proc/$pid/status" or return 'none';
	return (join('', <$f>) =~ /^Uid:\s+(.*)$/m)[0];
}

sub cached {
	my ($dir) = @_;
	opendir(my $dh, $dir) or return 0;
	my $n = grep { -f "$dir/$_" } readdir($dh);
	closedir($dh);
	return $n;
}
