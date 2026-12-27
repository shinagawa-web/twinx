#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http map rewrite stream stream_map stream_return stream_set/)
	->plan(14);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $arg_k $m {
        \~user   text;
        \~*x     star;
        ~^re     regex;
        default  none;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 $m;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $k $m {
        \~user   text;
        \~*x     star;
        ~^re     regex;
        default  none;
    }

    server {
        listen  127.0.0.1:8081;
        set     $k ~user;
        return  $m;
    }

    server {
        listen  127.0.0.1:8082;
        set     $k user;
        return  $m;
    }

    server {
        listen  127.0.0.1:8083;
        set     $k xuserx;
        return  $m;
    }

    server {
        listen  127.0.0.1:8084;
        set     $k ~*x;
        return  $m;
    }

    server {
        listen  127.0.0.1:8085;
        set     $k aXa;
        return  $m;
    }

    server {
        listen  127.0.0.1:8086;
        set     $k rest;
        return  $m;
    }
}

END

$t->run();

like(http_get('/?k=~user'), qr/\r\n\r\ntext$/, 'http tilde');
like(http_get('/?k=~USER'), qr/\r\n\r\ntext$/, 'http tilde, other case');
like(http_get('/?k=user'), qr/\r\n\r\nnone$/, 'http no tilde');
like(http_get('/?k=xuserx'), qr/\r\n\r\nnone$/, 'http inside');
like(http_get('/?k=~*x'), qr/\r\n\r\nstar$/, 'http tilde and star');
like(http_get('/?k=aXa'), qr/\r\n\r\nnone$/, 'http tilde and star, inside');
like(http_get('/?k=\~user'), qr/\r\n\r\nnone$/, 'http backslash');
like(http_get('/?k=rest'), qr/\r\n\r\nregex$/, 'http regex');

is(answer(8081), 'text', 'stream tilde');
is(answer(8082), 'none', 'stream no tilde');
is(answer(8083), 'none', 'stream inside');
is(answer(8084), 'star', 'stream tilde and star');
is(answer(8085), 'none', 'stream tilde and star, inside');
is(answer(8086), 'regex', 'stream regex');

sub answer {
	my ($port) = @_;
	return stream('127.0.0.1:' . port($port))->read();
}
