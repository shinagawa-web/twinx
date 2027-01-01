#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(2);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%/data;

        location /try/ {
            try_files $uri.html =404;
            proxy_pass http://127.0.0.1:8081;
        }
        location /old/ {
            rewrite ^/old/(.*)$ /try/$1 break;
            try_files $uri.html =404;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "$request_uri";
        }
    }
}

END

mkdir($t->testdir() . '/data');
mkdir($t->testdir() . '/data/try');
$t->write_file('data/try/x.html', 'X');
$t->run();

like(http_get('/try/x?q=1'), qr!\x0d\x0a\x0d\x0a/try/x\?q=1$!, 'URI as received');
like(http_get('/old/x?q=1'), qr!\x0d\x0a\x0d\x0a/try/x\.html\?q=1$!, 'after a rewrite');
