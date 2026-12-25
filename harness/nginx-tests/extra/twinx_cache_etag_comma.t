#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @cases = (
	['comma', 'If-None-Match: "a,b"', 304],
	['comma', 'If-None-Match: W/"a,b"', 304],
	['comma', 'If-None-Match: "x", "a,b"', 304],
	['comma', 'If-None-Match: "a,b" , "x"', 304],
	['comma', "If-None-Match: \"x\",,\t W/\"a,b\"\t,\"y\"", 304],
	['comma', 'If-None-Match: "x,"a,b"', 304],
	['comma', 'If-None-Match: "a,b"x, "a,b"', 304],
	['comma', 'If-None-Match: *', 304],
	['comma', 'If-None-Match: "a', 200],
	['comma', 'If-None-Match: "x", "a,b', 200],
	['comma', 'If-None-Match: "a,b"x', 200],
	['comma', 'If-None-Match: "a, b"', 200],
	['comma', 'If-Match: "a,b"', 200],
	['comma', 'If-Match: "x", "a,b"', 200],
	['comma', 'If-Match: *', 200],
	['comma', 'If-Match: W/"a,b"', 412],
	['comma', 'If-Match: "x", "a,b', 412],
	['weak', 'If-None-Match: "a,b"', 304],
	['weak', 'If-None-Match: "x", W/"a,b"', 304],
	['weak', 'If-Match: W/"a,b"', 200],
	['weak', 'If-Match: "a,b"', 412],
);

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)
	->plan(scalar @cases)->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_valid 200 1h;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /comma {
            add_header ETag '"a,b"';
            return 200 "BODY";
        }

        location /weak {
            add_header ETag 'W/"a,b"';
            return 200 "BODY";
        }
    }
}

EOC

$t->run();

http_get("/$_") for qw/comma weak/;

for (@cases) {
	my ($uri, $field, $status) = @$_;
	like(http(<<EOR), qr/^HTTP\/1.1 $status /, "$uri $field");
GET /$uri HTTP/1.0
Host: localhost
$field

EOR
}
