#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(7);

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

        location /c/ {
            alias %%TESTDIR%%/data/;
            try_files $uri $uri/fbc;
        }
        location /d {
            alias %%TESTDIR%%/data;
            try_files $uri $uri/fbd;
        }
        location /n/ {
            alias %%TESTDIR%%/data/;

            location ~ ^/n/([a-e]+)$ {
                try_files $uri /n/fbn$1;
            }
        }
        location /o/ {
            alias %%TESTDIR%%/data/;
            try_files $uri /other$uri/fbo;
        }
        location /p/ {
            alias %%TESTDIR%%/data/;
            try_files $uri /p/fbp;
        }
        location /r/ {
            root %%TESTDIR%%/data;
            try_files $uri $uri/fbr;
        }
        location ~ ^/x/[a-e]+$ {
            alias %%TESTDIR%%/data/none;
            try_files $uri $uri/fbx;
        }
        location ~ fb {
            return 200 "u=$uri";
        }
    }
}

END

mkdir($t->testdir() . '/data');

$t->run();

is(body('/c/abc'), 'u=abc/fbc', 'prefix with a slash');
is(body('/d/abc'), 'u=/abc/fbd', 'prefix without a slash');
is(body('/n/abc'), 'u=fbnabc', 'nested regex, inherited alias');
is(body('/o/abc'), 'u=/other/o/abc/fbo', 'result without the prefix');
is(body('/p/abc'), 'u=/p/fbp', 'last item without a variable');
is(body('/r/abc'), 'u=/r/abc/fbr', 'no alias');
is(body('/x/abc'), 'u=/x/abc/fbx', 'regex location with alias');

sub body {
	my ($uri) = @_;
	my $r = http_get($uri);
	return $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : $r if defined $r;
	return 'no answer';
}
