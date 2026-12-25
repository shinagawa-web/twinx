#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache slice/)->plan(16);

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

$t->write_file($_, '0123456789') for 'a.txt', 'b.txt';
$t->run();

for my $p ('/plain', '/cache') {
	is(head("$p/a.txt"), '200 10 -', "$p head");
	is(head("$p/a.txt"), '200 10 -', "$p head again");
	is(head("$p/b.txt", 'bytes=2-7'), '206 6 bytes 2-7/10', "$p range");
	is(head("$p/b.txt", 'bytes=2-7'), '206 6 bytes 2-7/10', "$p range again");
	is(head("$p/b.txt", 'bytes=5-'), '206 5 bytes 5-9/10', "$p range later slice");
	is(head("$p/b.txt", 'bytes=-3'), '206 3 bytes 7-9/10', "$p range suffix");
	is(head("$p/b.txt", 'bytes=0-1,4-5'), '200 10 -', "$p two ranges");
	like(http_get("$p/a.txt"), qr/^Content-Length: 10\x0d.*^0123456789$/ms,
		"$p get after head");
}

sub head {
	my ($uri, $range) = @_;
	my $r = http("HEAD $uri HTTP/1.0" . "\x0d\x0a"
		. 'Host: localhost' . "\x0d\x0a"
		. ($range ? "Range: $range\x0d\x0a" : '') . "\x0d\x0a");
	my ($status) = $r =~ m!^HTTP/1\.\d (\d+)!;
	my ($length) = $r =~ /^Content-Length: (\d+)/mi;
	my ($part) = $r =~ /^Content-Range: ([^\x0d]+)/mi;
	return join ' ', map { $_ // '-' } $status, $length, $part;
}
