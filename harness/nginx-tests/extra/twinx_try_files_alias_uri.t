#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format u "$request_uri $uri";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/u.log u;
        proxy_set_header X-Uri $uri;

        location /ip/ {
            alias %%TESTDIR%%/data/;
            try_files /x.html =404;
            proxy_pass http://127.0.0.1:8081;
        }
        location /w/ {
            alias %%TESTDIR%%/data/;
            try_files /w/x.html =404;
            proxy_pass http://127.0.0.1:8081;
        }
        location /v/ {
            alias %%TESTDIR%%/data/;
            try_files $uri =404;
            proxy_pass http://127.0.0.1:8081;
        }
        location /a/ {
            alias %%TESTDIR%%/data/;
            try_files /$arg_n =404;
            proxy_pass http://127.0.0.1:8081;
        }
        location /d/ {
            alias %%TESTDIR%%/data/;
            try_files /w/ =404;
            proxy_pass http://127.0.0.1:8081;
        }
        location ~ ^/r/ {
            alias %%TESTDIR%%/data;
            try_files /w/ =404;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "uri=$http_x_uri;";
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/data");
mkdir("$d/data/w");
$t->write_file('data/x.html', '');
$t->write_file('data/w/x.html', '');

$t->run();

like(http_get('/ip/q'), qr!uri=/ip//x.html;!, 'no variable');
like(http_get('/w/q'), qr!uri=/w//w/x.html;!, 'no variable, name with the prefix');
like(http_get('/v/x.html'), qr!uri=/v/x.html;!, 'variable');
like(http_get('/a/q?n=x.html'), qr!uri=/a//x.html;!, 'variable, name without the prefix');
like(http_get('/d/q'), qr!uri=/d//w;!, 'directory');
like(http_get('/r/q'), qr!uri=/r/q;!, 'directory, regex');

$t->stop();

my $log = $t->read_file('u.log');
like($log, qr!^/ip/q /ip//x.html$!m, 'log');
like($log, qr!^/w/q /w//w/x.html$!m, 'log, name with the prefix');
