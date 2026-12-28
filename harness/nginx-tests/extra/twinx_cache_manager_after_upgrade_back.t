#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use Digest::MD5 qw/ md5_hex /;

plan(skip_all => 'can leave orphaned process group')
	unless $ENV{TEST_NGINX_UNSAFE};

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=c:1m  inactive=3s;

    proxy_cache_key    $args;
    proxy_cache_valid  200 1h;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass   http://127.0.0.1:8081;
            proxy_cache  c;
        }

        location /pid {
            return 200 $pid;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
    }
}

EOC

$t->write_file('t.html', 'SEE-THIS');
$t->run()->plan(11);

my $d = $t->testdir();
my $pid = $t->read_file('nginx.pid');
chomp $pid;

http_get('/t.html?before');

kill 'USR2', $pid;
ok(wait_for(10, sub { -s "$d/nginx.pid" && -e "$d/nginx.pid.oldbin" }),
	'new master');

my $new = $t->read_file('nginx.pid');
chomp $new;
ok(wait_for(10, sub { started($t, $new) }), 'new worker');

my ($first) = started($t, $pid);
kill 'WINCH', $pid;
ok(wait_for(10, \&worker_exited, $t, $pid, $first), 'old workers stopped');

kill 'HUP', $pid;
ok(wait_for(10, sub { started($t, $pid) == 2 }), 'old workers started again');

my ($worker) = started($t, $new);
kill 'WINCH', $new;
ok(wait_for(10, \&worker_exited, $t, $new, $worker), 'new workers stopped');

my $again = (started($t, $pid))[1] // 'none';
like(http_get('/pid'), qr/\x0d\x0a\x0d\x0a$again$/, 'started worker serves');

kill 'WINCH', $pid;
ok(wait_for(10, \&worker_exited, $t, $pid, $again), 'old workers stopped again');

kill 'QUIT', $new;
ok(wait_for(10, sub { ! -e "$d/nginx.pid.oldbin" }), 'back to old master');

like(http_get('/t.html?after'), qr/SEE-THIS/, 'old master serves');

my $file = "$d/cache/" . md5_hex('after');
ok(wait_for(2, sub { -e $file }), 'cached');
ok(wait_for(25, sub { ! -e $file }), 'removed after inactive');

sub wait_for {
	my ($seconds, $check, @args) = @_;

	for (1 .. $seconds * 20) {
		return 1 if $check->(@args);
		select undef, undef, undef, 0.05;
	}

	return 0;
}

sub started {
	my ($t, $pid) = @_;
	my @workers = $t->read_file('error.log')
		=~ /\[notice\] $pid#\d+: start worker process (\d+)$/mg;
	return @workers;
}

sub worker_exited {
	my ($t, $pid, $worker) = @_;
	return $t->read_file('error.log')
		=~ /\[notice\] $pid#\d+: worker process $worker exited with code 0$/m;
}
