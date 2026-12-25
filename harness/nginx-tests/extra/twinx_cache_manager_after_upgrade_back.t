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

my $t = Test::Nginx->new()->has(qw/http proxy cache/)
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
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
    }
}

EOC

$t->write_file('t.html', 'SEE-THIS');
$t->run()->plan(6);

my $d = $t->testdir();
my $pid = $t->read_file('nginx.pid');
chomp $pid;

http_get('/t.html?before');

kill 'USR2', $pid;
ok(wait_for(10, sub { -s "$d/nginx.pid" && -e "$d/nginx.pid.oldbin" }),
	'new master');

kill 'WINCH', $pid;
ok(wait_for(10, \&worker_exited, $t, $pid), 'old workers stopped');

kill 'QUIT', $t->read_file('nginx.pid');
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

sub worker_exited {
	my ($t, $pid) = @_;
	return $t->read_file('error.log')
		=~ /\[notice\] $pid#.*worker process \d+ exited with code 0/;
}
