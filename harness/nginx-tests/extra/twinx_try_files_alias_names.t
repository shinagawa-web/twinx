#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(9);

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

        location /i/ {
            alias %%TESTDIR%%/data/;
            try_files /i/f.html =404;
        }
        location /j/ {
            alias %%TESTDIR%%/data/;
            try_files /j/f.html =404;
        }
        location /v/ {
            alias %%TESTDIR%%/data/;
            try_files /v/$arg_n =404;
        }
        location /long/ {
            alias %%TESTDIR%%/data/;
            try_files /$arg_n =404;
        }
        location /e {
            alias %%TESTDIR%%/data;
            try_files /e/f.html =404;
        }
        location /s/ {
            alias %%TESTDIR%%/data/;
            try_files /s/d/ =404;
        }
        location /k/ {
            alias %%TESTDIR%%/data/;
            try_files /k/d/ =404;
        }
        location /w/ {
            alias %%TESTDIR%%/data/;
            try_files /w/$arg_n/ =404;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/data");
mkdir("$d/data/$_") for qw/i d s s\/d/;
$t->write_file('data/f.html', 'stripped');
$t->write_file('data/lo', 'short');
$t->write_file('data/i/f.html', 'whole');

$t->run();

like(http_get('/i/q'), qr/ 200 .*whole$/s, 'no variable');
like(http_get('/j/q'), qr/ 404 /, 'no variable, only the file without the prefix');
like(http_get('/e/q'), qr/ 404 /, 'no variable, prefix without a slash');
like(http_get('/v/q?n=f.html'), qr/ 200 .*stripped$/s, 'variable');
like(http_get('/long/q?n=lo'), qr/ 200 .*short$/s, 'variable, shorter than the prefix');
like(http_get('/s/'), qr/ 301 /, 'directory');
like(http_get('/k/'), qr/ 404 /, 'directory, only the one without the prefix');
like(http_get('/w/?n=d'), qr/ 301 /, 'directory, variable');
like(http_get('/w/?n=f.html'), qr/ 404 /, 'directory, variable, a file');
