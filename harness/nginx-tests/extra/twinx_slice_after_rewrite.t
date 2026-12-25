#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache slice rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=NAME:1m;
    log_format up '$request_uri $http_range $status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        slice 4;
        proxy_set_header Range $slice_range;

        location /cache/ {
            rewrite ^/cache/(.*)$ /base/$1 break;
            proxy_cache NAME;
            proxy_cache_key $uri$slice_range;
            proxy_cache_valid 200 206 1h;
            proxy_pass http://127.0.0.1:8081/other/;
        }

        location /plain/ {
            rewrite ^/plain/(.*)$ /base/$1 break;
            proxy_pass http://127.0.0.1:8081/other/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            access_log %%TESTDIR%%/up.log up;
            alias %%TESTDIR%%/;
        }

        location /base/ {
            access_log %%TESTDIR%%/up.log up;
            alias %%TESTDIR%%/;
        }
    }
}

END

$t->write_file('a b', '0123456789');
$t->run();

my @slices = map { "/base/a%20b?x=1 bytes=$_ 206" } '0-3', '4-7', '8-11';

like(http_get('/plain/a%20b?x=1'), qr/ 200 .*\x0d\x0a\x0d\x0a0123456789$/s, 'plain');
like(http_get('/cache/a%20b?x=1'), qr/ 200 .*\x0d\x0a\x0d\x0a0123456789$/s, 'cache');
like(http_get('/cache/a%20b?x=1'), qr/ 200 .*\x0d\x0a\x0d\x0a0123456789$/s, 'cached');
like(range('/plain/a%20b?x=1', '5-6'), qr/ 206 .*\x0d\x0a\x0d\x0a56$/s, 'range');

$t->stop();

my @asked = split /\n/, $t->read_file('up.log');

is(join("\n", @asked[0 .. 2]), join("\n", @slices), 'plain slices');
is(join("\n", @asked[3 .. 5]), join("\n", @slices), 'cache slices');
is($asked[6], $slices[1], 'range slice');
is(@asked, 7, 'upstream requests');

sub range {
	my ($uri, $range) = @_;
	return http("GET $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0aRange: bytes=$range\x0d\x0a\x0d\x0a");
}
