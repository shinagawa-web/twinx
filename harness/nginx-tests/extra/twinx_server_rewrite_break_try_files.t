#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite proxy slice/)->plan(16);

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

        rewrite ^/b/(.*)$ /$1 break;

        location /uri/ {
            try_files $uri $uri.html /last/x;
            proxy_pass http://127.0.0.1:8081/c/;
        }
        location /last/ {
            try_files /last/f =404;
            proxy_pass http://127.0.0.1:8081/c/;
        }
        location /named/ {
            try_files $uri @named;
            proxy_pass http://127.0.0.1:8081/c/;
        }
        location @named {
            rewrite ^ /last/x last;
        }
        location /slice/ {
            slice 1k;
            try_files $uri =404;
            proxy_set_header Range $slice_range;
            proxy_pass http://127.0.0.1:8081/c/;
        }
        location /alias/ {
            alias %%TESTDIR%%/uri/;
            try_files $uri =404;
            proxy_pass http://127.0.0.1:8081/c/;
        }
        location /in/ {
            rewrite ^/in/l/(.*)$ /in/$1 break;
            try_files $uri =404;
            proxy_pass http://127.0.0.1:8081/c/;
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
mkdir("$d/$_") for qw/uri last named slice in/;
$t->write_file($_, '') for qw!uri/f uri/m.html last/f named/f slice/f in/f!;
$t->write_file('uri/s p', '');
$t->run();

like(http_get('/uri/f'), qr!up=/c/f\.!, 'found');
like(http_get('/uri/m'), qr!up=/c/m\.html\.!, 'second found');
like(http_get('/uri/none'), qr!up=/c/f\.!, 'last uri');
like(http_get('/named/f'), qr!up=/c/f\.!, 'found before named');
like(http_get('/named/none'), qr!up=/c/f\.!, 'named');
like(http_get('/slice/f'), qr!up=/c/f\.!, 'slice');
like(http_get('/alias/f'), qr!up=/c/f\.!, 'alias');
like(http_get('/in/f'), qr!up=/c/f\.!, 'location');

like(http_get('/b/uri/f'), qr!up=/uri/f\.!, 'break, found');
like(http_get('/b/uri/s%20p?z=1'), qr!up=/uri/s%20p\?z=1\.!, 'break, found, escaped');
like(http_get('/b/uri/m'), qr!up=/uri/m\.html\.!, 'break, second found');
like(http_get('/b/uri/none'), qr!up=/c/f\.!, 'break, last uri');
like(http_get('/b/named/none'), qr!up=/last/f\.!, 'break, named');
like(http_get('/b/slice/f'), qr!up=/slice/f\.!, 'break, slice');
like(http_get('/b/alias/f'), qr! 500 !, 'break, alias');
like(http_get('/in/l/f'), qr!up=/in/f\.!, 'break in location');
