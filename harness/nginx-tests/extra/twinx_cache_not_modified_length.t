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
	['/c/small', 'If-None-Match: "ab"', '304 MISS 200 5'],
	['/c/small', 'If-None-Match: "ab"', '304 HIT - -'],
	['/c/big', 'If-None-Match: "ab"', '304 MISS 200 200000'],
	['/c/big', 'X-A: b', '200 HIT - -'],
	['/c/small?a', 'If-None-Match: "x"', '200 MISS 200 5'],
	['/c/small?b', 'If-Match: "x"', '412 MISS 200 0'],
	['/s/small', 'If-None-Match: "ab"', '200 - 200 5'],
);

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    proxy_cache_valid  200 1h;
    proxy_cache_key    $request_uri;

    log_format  length  '$status $upstream_cache_status $upstream_status $upstream_response_length';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log  %%TESTDIR%%/length.log  length;

        location /c/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache NAME;
        }

        location /s/ {
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        etag off;
        add_header ETag '"ab"';

        location /small {
            return 200 "BODY\n";
        }

        location /big {
        }
    }
}

EOC

$t->write_file('big', 'x' x 200000);
$t->run()->plan(scalar @cases);

get($_->[0], $_->[1]) for @cases;

$t->stop();

my @lines = split /\n/, $t->read_file('length.log');

is($lines[$_], $cases[$_][2], "$cases[$_][0] $cases[$_][1]") for 0 .. $#cases;

sub get {
	my ($uri, $field) = @_;
	http(<<EOR);
GET $uri HTTP/1.0
Host: localhost
$field

EOR
}
