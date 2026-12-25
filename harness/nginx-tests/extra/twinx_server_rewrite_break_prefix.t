#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite proxy/)->plan(18);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_log %%TESTDIR%%/rewritten.log;

        rewrite ^/a/(.*)$ /i/$1 break;
        rewrite ^/p/(.*)$ /q/$1 break;
        rewrite ^/r/(.*)$ /e/$1 break;
        rewrite ^/s/(.*)$ /n/$1 break;
        rewrite ^/b/(.*)$ /i/$1;
        rewrite ^/d/(.*)$ /q/$1;
        break;

        location /i/ {
            rewrite ^/i/l/(.*)$ /i/$1 last;
            alias %%TESTDIR%%/data/;
        }
        location /q/ {
            rewrite ^/q/l/(.*)$ /q/$1 last;
            proxy_pass http://127.0.0.1:8081/c/;
        }
        location /e/ {
            error_page 418 =200 /i/f.html;
            error_page 419 =200 /q/x;
            if ($arg_proxy) { return 419; }
            return 418;
        }
        location /n/ {
            error_page 418 = @n;
            return 418;
        }
        location @n {
            rewrite ^ /q/x last;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        return 200 "up=$request_uri.";
    }
}

EOC

my $d = $t->testdir();
mkdir("$d/data");
$t->write_file('data/f.html', 'FILE');
$t->run();

like(http_get('/i/f.html'), qr/ 200 .*FILE/s, 'alias');
like(http_get('/i/l/f.html'), qr/ 200 .*FILE/s, 'alias, last in location');
like(http_get('/a/f.html'), qr/ 500 /, 'alias, rewrite break');
like(http_get('/a/l/f.html'), qr/ 500 /, 'alias, rewrite break and last');
like(http_get('/b/f.html'), qr/ 500 /, 'alias, break directive');
like(http_get('/b/l/f.html'), qr/ 500 /, 'alias, break directive and last');
like(http_get('/r/x'), qr/ 200 .*FILE/s, 'alias, internal redirect');

like(http_get('/q/x'), qr!up=/c/x\.!, 'proxy');
like(http_get('/q/l/x'), qr!up=/c/x\.!, 'proxy, last in location');
like(http_get('/p/x'), qr!up=/q/x\.!, 'proxy, rewrite break');
like(http_get('/p/x%20y?z=1'), qr!up=/q/x%20y\?z=1\.!, 'proxy, escaped');
like(http_get('/p/l/x'), qr!up=/q/x\.!, 'proxy, rewrite break and last');
like(http_get('/d/x'), qr!up=/q/x\.!, 'proxy, break directive');
like(http_get('/d/l/x'), qr!up=/q/x\.!, 'proxy, break directive and last');
like(http_get('/r/x?proxy=1'), qr!up=/c/x\.!, 'proxy, internal redirect');
like(http_get('/n/x'), qr!up=/c/x\.!, 'proxy, named location');
like(http_get('/s/x'), qr!up=/q/x\.!, 'proxy, rewrite break and named location');
like(http_get('/q/x'), qr!up=/c/x\.!, 'proxy, next request');
