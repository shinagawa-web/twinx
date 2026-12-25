#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache slice rewrite/)->plan(14);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=NAME:1m;
    proxy_cache_valid 200 206 1h;
    proxy_set_header Range $slice_range;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /set/ {
            slice 4;
            set $key $uri;
            proxy_cache NAME;
            proxy_cache_key set$key$slice_range;
            proxy_pass http://127.0.0.1:8081/;
        }

        location ~ ^/regex/(.+)$ {
            slice 4;
            proxy_cache NAME;
            proxy_cache_key regex$1$slice_range;
            proxy_pass http://127.0.0.1:8081/$1;
        }

        location /rewrite/ {
            slice 4;
            rewrite ^/rewrite/(.+)$ /$1 break;
            proxy_cache NAME;
            proxy_cache_key rewrite$1$slice_range;
            proxy_pass http://127.0.0.1:8081/none/;
        }

        location /raw/ {
            slice 4;
            proxy_cache NAME;
            proxy_cache_key raw$request_uri$slice_range;
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        etag off;

        location / {
            root %%TESTDIR%%;
        }

        location /raw/ {
            alias %%TESTDIR%%/;
            if ($request_uri !~ %2F) {
                return 404;
            }
        }
    }
}

END

mkdir($t->testdir() . '/d');
$t->write_file('a', 'aaaabbbbcc');
$t->write_file('b', '0000111122');
$t->write_file('d/a', 'AAAABBBBCC');
$t->write_file('d/b', '3333444455');
$t->run();

for (1 .. 2) {
	is(body('/set/a'), 'aaaabbbbcc', "set, first file, $_");
	is(body('/set/b'), '0000111122', "set, second file, $_");
	is(body('/regex/a'), 'aaaabbbbcc', "regex, first file, $_");
	is(body('/regex/b'), '0000111122', "regex, second file, $_");
	is(body('/rewrite/b'), '0000111122', "rewrite, $_");
	is(body('/raw/d%2Fa'), 'AAAABBBBCC', "encoded, first file, $_");
	is(body('/raw/d%2Fb'), '3333444455', "encoded, second file, $_");
}

sub body {
	my ($uri) = @_;
	my $r = http_get($uri);
	return defined $r && $r =~ /^HTTP\/1\.1 200 .*?\x0d\x0a\x0d\x0a(.*)$/s ? $1 : $r;
}
