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
	->has(qw/http ssi addition auth_request proxy rewrite/)->plan(12);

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

        error_page  404  /err.html;

        location = /ssi.html { ssi on; }
        location = /after.html { add_after_body /missing.html; }
        location = /before.html { add_before_body /missing.html; }
        location = /up.html { ssi on; }
        location = /plain.html { ssi on; }
        location = /once.html { ssi on; }
        location = /again.html { ssi on; }

        location /up/ {
            proxy_pass              http://127.0.0.1:8081/;
            proxy_intercept_errors  on;
            error_page              503  /err.html;
        }

        location /plain/ {
            proxy_pass  http://127.0.0.1:8081/;
            error_page  503  /err.html;
        }

        location = /once {
            error_page  500  /second;
            return      500;
        }

        location = /again {
            recursive_error_pages  on;
            error_page             500  /second;
            return                 500;
        }

        location = /second {
            error_page  403  /err.html;
            return      403;
        }

        location /a200/ { alias %%TESTDIR%%/; auth_request /auth200; }
        location /a204/ { alias %%TESTDIR%%/; auth_request /auth204; }
        location /a403/ { alias %%TESTDIR%%/; auth_request /auth403; }
        location /akept/ { alias %%TESTDIR%%/; auth_request /authkept; }
        location /aup/ { alias %%TESTDIR%%/; auth_request /authup; }

        location = /auth200 { error_page 500 =200 /ok; return 500; }
        location = /auth204 { error_page 500 =204 /ok; return 500; }
        location = /auth403 { error_page 500 =403 /ok; return 500; }
        location = /authkept { error_page 500 /ok; return 500; }

        location = /authup {
            proxy_pass              http://127.0.0.1:8081;
            proxy_intercept_errors  on;
            error_page              503  =200  /ok;
        }

        location = /ok { return 200 OK; }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return  503  UPSTREAM;
        }
    }
}

EOC

$t->write_file('err.html', 'CONFIGURED');
$t->write_file('page.html', 'PAGE');
$t->write_file('after.html', 'PAGE+');
$t->write_file('before.html', '+PAGE');
$t->write_file('ssi.html', '[<!--#include virtual="/missing.html" -->]');
$t->write_file('up.html', '[<!--#include virtual="/up/x" -->]');
$t->write_file('plain.html', '[<!--#include virtual="/plain/x" -->]');
$t->write_file('once.html', '[<!--#include virtual="/once" -->]');
$t->write_file('again.html', '[<!--#include virtual="/again" -->]');

$t->run();

is(body(http_get('/ssi.html')), '[CONFIGURED]', 'ssi include');
is(body(http_get('/after.html')), 'PAGE+CONFIGURED', 'add_after_body');
is(body(http_get('/before.html')), 'CONFIGURED+PAGE',
	'add_before_body');
is(body(http_get('/up.html')), '[CONFIGURED]',
	'proxy_intercept_errors on');
is(body(http_get('/plain.html')), '[UPSTREAM]',
	'proxy_intercept_errors off');
like(http_get('/once.html'), qr/\[<html>.*403 Forbidden.*\]/s,
	'recursive_error_pages off');
is(body(http_get('/again.html')), '[CONFIGURED]',
	'recursive_error_pages on');

like(http_get('/a200/page.html'), qr/ 200 .*PAGE/s, 'auth_request =200');
like(http_get('/a204/page.html'), qr/ 200 .*PAGE/s, 'auth_request =204');
like(http_get('/a403/page.html'), qr/ 403 /, 'auth_request =403');
like(http_get('/akept/page.html'), qr/ 500 /, 'auth_request status kept');
like(http_get('/aup/page.html'), qr/ 200 .*PAGE/s,
	'auth_request proxy_intercept_errors on');

sub body {
	my ($r) = @_;
	return (split /\x0d\x0a\x0d\x0a/, $r, 2)[1] // '';
}
