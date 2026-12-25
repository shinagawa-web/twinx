#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache slice/)->plan(24);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        slice 4;
        proxy_set_header Range $slice_range;

        location /plain/ {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /cache/ {
            proxy_cache NAME;
            proxy_cache_key $uri$slice_range;
            proxy_cache_valid 206 1m;
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
    }
}

END

$t->write_file('a.txt', '0123456789');
$t->run();

my ($etag) = http_get('/plain/a.txt') =~ /^ETag: ([^\x0d]+)/mi;

for my $p ('/plain', '/cache') {
	for my $m ('GET', 'HEAD') {
		my $n = "$p $m";
		is(range($m, "$p/a.txt", 'bytes=11-'), '416 bytes */10', "$n behind");
		is(range($m, "$p/a.txt", 'bytes=11-'), '416 bytes */10', "$n again");
		is(range($m, "$p/a.txt", 'bytes=10-'), '416 bytes */10', "$n at end");
		is(range($m, "$p/a.txt", 'bytes=5-3'), '416 bytes */10', "$n reversed");
		is(range($m, "$p/a.txt", 'bytes=x'), '416 bytes */10', "$n invalid");
		is(range($m, "$p/a.txt", 'bytes=11-', "If-Range: $etag\x0d\x0a"),
			'416 bytes */10', "$n if-range");
	}
}

sub range {
	my ($method, $uri, $range, $more) = @_;
	my $r = http("$method $uri HTTP/1.0" . "\x0d\x0a"
		. 'Host: localhost' . "\x0d\x0a"
		. "Range: $range\x0d\x0a" . ($more // '') . "\x0d\x0a");
	my ($status) = $r =~ m!^HTTP/1\.\d (\d+)!;
	my ($part) = $r =~ /^Content-Range: ([^\x0d]+)/mi;
	return join ' ', map { $_ // '-' } $status, $part;
}
