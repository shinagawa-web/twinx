#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(15);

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

        location /x/ {
            rewrite ^/x/(.*)$ $1 last;
        }
        location /break/ {
            root %%TESTDIR%%/d;
            add_header X-URI $uri always;
            rewrite ^/break/(.*)$ $1 break;
        }
        location /try/ {
            try_files /none @name;
        }
        location /tryunknown/ {
            try_files /none @unknown;
        }
        location /error/ {
            error_page 404 = @name;
            return 404;
        }
        location /page/ {
            error_page 404 = @name;
            rewrite ^/page/(.*)$ $1 last;
        }
        location ~ ^@(found|dir) {
            return 200 "regex:$uri:$args";
        }
        location @name {
            return 200 "named:$uri";
        }
        location @dir/index.html {
            return 200 "named:$uri";
        }
        location @found {
            return 200 "named:$uri";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        rewrite ^/x/(.*)$ $1 last;

        location /try/ {
            try_files /none @name;
        }
        location @name {
            return 200 "named:$uri";
        }
    }
}

END

mkdir($t->testdir() . "/$_") for 'd', 'd/@dir', 'd@dir';
$t->write_file("$_/index.html", 'index') for 'd/@dir', 'd@dir';

$t->run();

like(http_get('/x/@name'), qr/^HTTP\S+ 404 /, 'name');
like(http_get('/x/%40name'), qr/^HTTP\S+ 404 /, 'escaped name');
like(http_get('/x/@unknown'), qr/^HTTP\S+ 404 /, 'unknown name');
like(http_get('/x/@name?a=b'), qr/^HTTP\S+ 404 /, 'name with arguments');
like(http_get('/page/@name'), qr/^HTTP\S+ 404 /, 'name after error_page');

like(http_get('/x/@found'), qr/\x0d\x0aregex:\@found:$/, 'regex location');
like(http_get('/x/@found?a=b'), qr/\x0d\x0aregex:\@found:a=b$/,
	'regex location with arguments');

like(http_get('/break/@name'), qr/^HTTP\S+ 404 .*X-URI: \@name\x0d/s, 'break');
like(http_get('/break/@dir/'), qr/\x0d\x0aregex:\@dir\/index.html:$/,
	'index after break');

like(get('/x/@name'), qr/^HTTP\S+ 404 /, 'server');
like(get('/x/@name?a=b'), qr/^HTTP\S+ 404 /, 'server with arguments');
like(get('/try/a'), qr/\x0d\x0anamed:\/try\/a$/, 'server try_files');

like(http_get('/try/a'), qr/\x0d\x0anamed:\/try\/a$/, 'try_files');
like(http_get('/tryunknown/a'), qr/^HTTP\S+ 500 /, 'try_files unknown name');
like(http_get('/error/a'), qr/\x0d\x0anamed:\/error\/a$/, 'error_page');

sub get {
	my ($uri) = @_;
	return http_get($uri, socket => IO::Socket::INET->new(
		Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8081)));
}
