#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy cache auth_request rewrite/)->plan(21);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=auth:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        auth_request_set  $s  $upstream_status;
        auth_request_set  $a  $upstream_addr;
        auth_request_set  $t  "$upstream_connect_time $upstream_header_time $upstream_response_time";
        auth_request_set  $l  $upstream_response_length;
        auth_request_set  $c  $upstream_cache_status;

        add_header  X-Status  "$s;"  always;
        add_header  X-Addr    "$a;"  always;
        add_header  X-Times   "$t;"  always;
        add_header  X-Length  "$l;"  always;
        add_header  X-Cache   "$c;"  always;
        add_header  X-Main    "$upstream_status;"  always;

        location /file/ {
            auth_request  /auth/200;
            alias         %%TESTDIR%%/;
        }

        location /proxy {
            auth_request  /auth/200;
            proxy_pass    http://127.0.0.1:8081/main;
        }

        location /denied/ {
            auth_request  /auth/401;
            alias         %%TESTDIR%%/;
        }

        location /cached/ {
            auth_request  /cache/200;
            alias         %%TESTDIR%%/;
        }

        location /local/ {
            auth_request  /none;
            alias         %%TESTDIR%%/;
        }

        location /auth/ {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /cache/ {
            proxy_pass         http://127.0.0.1:8081/auth/;
            proxy_cache        auth;
            proxy_cache_valid  200  1m;
        }

        location /none {
            return  204;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /auth/200 {
            return  200  "allowed";
        }

        location /auth/401 {
            return  401;
        }

        location /main {
            return  202  "main";
        }
    }
}

EOC

$t->write_file('t.txt', 'text');
$t->run();

my $addr = '127.0.0.1:' . port(8081);
my $times = qr/^\d+\.\d{3} \d+\.\d{3} \d+\.\d{3};$/;

my $r = http_get('/file/t.txt');
like($r, qr/ 200 .*text$/s, 'file');
is(field($r, 'Status'), '200;', 'file - status');
is(field($r, 'Addr'), "$addr;", 'file - addr');
like(field($r, 'Times'), $times, 'file - times');
is(field($r, 'Length'), '0;', 'file - length');
is(field($r, 'Cache'), ';', 'file - no cache');
is(field($r, 'Main'), ';', 'file - no upstream of its own');

$r = http_get('/proxy');
like($r, qr/ 202 .*main$/s, 'proxy');
is(field($r, 'Status'), '200;', 'proxy - status');
is(field($r, 'Addr'), "$addr;", 'proxy - addr');
like(field($r, 'Times'), $times, 'proxy - times');
is(field($r, 'Main'), '202;', 'proxy - its own status');

$r = http_get('/denied/t.txt');
like($r, qr/ 401 /, 'denied');
is(field($r, 'Status'), '401;', 'denied - status');
is(field($r, 'Addr'), "$addr;", 'denied - addr');

$r = http_get('/cached/t.txt');
is(field($r, 'Cache'), 'MISS;', 'cache - miss');
is(field($r, 'Status'), '200;', 'cache - miss status');
is(field($r, 'Length'), '7;', 'cache - miss length');

$r = http_get('/cached/t.txt');
is(field($r, 'Cache'), 'HIT;', 'cache - hit');
is(field($r, 'Status'), ';', 'cache - hit without status');

is(field(http_get('/local/t.txt'), 'Status'), ';', 'no upstream');

sub field {
	my ($r, $name) = @_;
	return $r =~ /^X-$name: (.*?)\x0d?$/m ? $1 : undef;
}
