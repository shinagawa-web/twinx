#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http ssi addition auth_request rewrite/)->plan(11);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /named.html { ssi on; }
        location = /named_eq.html { ssi on; }
        location = /url.html { ssi on; }
        location = /url_eq.html { ssi on; }
        location = /absent.html { ssi on; }
        location = /before.html { add_before_body /named; }

        location = /named { error_page 404 @n; return 404; }
        location = /named_eq { error_page 502 = @ok; return 502; }
        location = /url { error_page 404 http://example.com/; return 404; }
        location = /url_eq {
            error_page  404  =301  http://example.com/;
            return      404;
        }
        location = /absent { error_page 404 @absent; return 404; }

        location /a/ { alias %%TESTDIR%%/; auth_request /named; }
        location /a_eq/ { alias %%TESTDIR%%/; auth_request /named_eq; }
        location /a_403/ { alias %%TESTDIR%%/; auth_request /named_403; }
        location /a_url/ { alias %%TESTDIR%%/; auth_request /forbidden; }
        location /a_url_eq/ { alias %%TESTDIR%%/; auth_request /forbidden_eq; }

        location = /named_403 { error_page 404 =403 @ok; return 404; }
        location = /forbidden {
            error_page  403  http://example.com/;
            return      403;
        }
        location = /forbidden_eq {
            error_page  403  =200  http://example.com/;
            return      403;
        }

        location @n { return 200 "NAMED $uri"; }
        location @ok { return 200 OK; }
    }
}

EOC

$t->write_file('page.html', 'PAGE');
$t->write_file('before.html', '+PAGE');
$t->write_file("$_.html", "[<!--#include virtual=\"/$_\" -->]")
	for qw/named named_eq url url_eq absent/;

$t->run();

is(body(http_get('/named.html')), '[NAMED /named]', 'include named');
is(body(http_get('/named_eq.html')), '[OK]', 'include named =');
like(http_get('/url.html'), qr/ 200 .*\[<html>.*<title>302 .*\]/s,
	'include url');
like(http_get('/url_eq.html'), qr/ 200 .*\[<html>.*<title>301 .*\]/s,
	'include url =301');
like(http_get('/absent.html'), qr/\[<html>.*500 Internal.*\]/s,
	'include absent named');
is(body(http_get('/before.html')), 'NAMED /named+PAGE',
	'add_before_body named');

like(http_get('/a/page.html'), qr/ 500 /, 'auth_request named');
like(http_get('/a_eq/page.html'), qr/ 200 .*PAGE/s, 'auth_request named =');
like(http_get('/a_403/page.html'), qr/ 403 /, 'auth_request named =403');
like(http_get('/a_url/page.html'), qr/ 500 /, 'auth_request url');
like(http_get('/a_url_eq/page.html'), qr/ 500 /, 'auth_request url =200');

sub body {
	my ($r) = @_;
	return (split /\x0d\x0a\x0d\x0a/, $r, 2)[1] // '';
}
