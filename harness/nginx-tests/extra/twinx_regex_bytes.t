#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map proxy rewrite/)->plan(25);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $arg_a $kind {
        default              other;
        "~^([\x80-\xff])."   "high:$1";
        "~^\w+$"             word;
    }

    map $arg_a $kind_i {
        default                  other;
        "~*^k([\x80-\xff])."     "high:$1";
        "~(?i)^K\w+$"            word;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /end/ {
            if ($uri ~ "\.(bak|sql)$") {
                return 200 "match:$1";
            }
            return 200 "none";
        }
        location /end_i/ {
            if ($uri ~ "(?i)\.(BAK|SQL)$") {
                return 200 "match:$1";
            }
            return 200 "none";
        }
        location /high {
            if ($arg_a ~ "[\x80-\xff]") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /high_i {
            if ($arg_a ~ "(?i)[\x80-\xff]") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /nonword {
            if ($arg_a ~ "\W") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /nonword_i {
            if ($arg_a ~* "\W") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /word {
            if ($arg_a ~ "^\w+$") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /word_i {
            if ($arg_a ~* "^\w+$") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /letter {
            if ($arg_a ~ "^\p{L}+$") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /upper {
            if ($arg_a ~* "^\p{Lu}+$") {
                return 200 "match";
            }
            return 200 "none";
        }
        location /map {
            return 200 "$kind";
        }
        location /map_i {
            return 200 "$kind_i";
        }
        location /cut/ {
            rewrite ^/cut/(..) /to/$1 break;
            proxy_pass http://127.0.0.1:8081;
        }
        location /cut_i/ {
            rewrite (?i)^/CUT_I/(..) /to/$1 break;
            proxy_pass http://127.0.0.1:8081;
        }
        location / {
            rewrite ^/(..) /$1;
            return 200 "got:$1";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "uri:$request_uri";
        }
    }
}

END

$t->run();

my $c = "\xe2\x82\xac";

like(http_get('/end/x.sql%0A'), qr/match:sql$/, 'end before a newline');
like(http_get('/end/x.sql%0A%0A'), qr/none$/, 'end before two newlines');
like(http_get('/end_i/x.sql%0A'), qr/match:sql$/,
	'end before a newline, caseless');
like(http_get("/high?a=$c"), qr/match$/, 'range of bytes');
like(http_get('/high?a=abc'), qr/none$/, 'range of bytes, ascii');
like(http_get("/high_i?a=$c"), qr/match$/, 'range of bytes, caseless');
like(http_get('/high_i?a=ks'), qr/none$/, 'range of bytes, caseless ascii');
like(http_get("/nonword?a=a\xc3\xa9"), qr/match$/, 'not a word');
like(http_get("/nonword_i?a=a\xc3\xa9"), qr/match$/, 'not a word, caseless');
like(http_get("/word?a=a\xc3\xa9"), qr/none$/, 'word');
like(http_get('/word?a=abc'), qr/match$/, 'word, ascii');
like(http_get("/word_i?a=a\xc3\xa9"), qr/none$/, 'word, caseless');
like(http_get("/map?a=$c"), qr/high:\xe2$/, 'map, capture of one byte');
like(http_get("/map?a=a\xc3\xa9"), qr/other$/, 'map, word');
like(http_get("/map_i?a=K$c"), qr/high:\xe2$/,
	'map, capture of one byte, caseless');
like(http_get("/map_i?a=ka\xc3\xa9"), qr/other$/, 'map, word, caseless');
like(http_get('/cut/%E2%82%ACz'), qr!uri:/to/%E2%82$!,
	'rewrite, capture to a backend');
like(http_get('/cut_i/%E2%82%ACz'), qr!uri:/to/%E2%82$!,
	'rewrite, capture to a backend, caseless');
like(http_get('/%E2%82%ACz'), qr/got:\xe2\x82$/, 'rewrite, capture in return');
like(http_get('/%C3%A9%C3%A9'), qr/got:\xc3\xa9$/,
	'rewrite, capture of a whole character');
like(http_get("/letter?a=a\xe9"), qr/match$/, 'property');
like(http_get("/letter?a=a\xc3\xa9"), qr/none$/, 'property, not a letter');
like(http_get('/letter?a=a1'), qr/none$/, 'property, ascii');
like(http_get("/upper?a=a\xe9"), qr/match$/, 'property, caseless');
like(http_get("/upper?a=a\xc3\xa9"), qr/none$/,
	'property, caseless, not a letter');
