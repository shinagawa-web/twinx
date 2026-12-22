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
	->has(qw/http access addition auth_basic auth_request proxy rewrite ssi/)
	->plan(31);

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

        root %%TESTDIR%%;
        auth_basic_user_file %%TESTDIR%%/htpasswd;

        location = /auth_deny {
            deny all;
            proxy_pass http://127.0.0.1:8081/204;
        }

        location = /auth_basic {
            auth_basic "sub";
            proxy_pass http://127.0.0.1:8081/204;
        }

        location = /auth_nested {
            auth_request /auth_403;
            proxy_pass http://127.0.0.1:8081/204;
        }

        location = /auth_moved {
            rewrite ^ /auth_deny;
        }

        location = /auth_403 {
            proxy_pass http://127.0.0.1:8081/403;
        }

        location = /auth_401 {
            proxy_pass http://127.0.0.1:8081/401;
        }

        location /by_deny/ {
            alias %%TESTDIR%%/;
            auth_request /auth_deny;
        }

        location /by_basic/ {
            alias %%TESTDIR%%/;
            auth_request /auth_basic;
        }

        location /by_nested/ {
            alias %%TESTDIR%%/;
            auth_request /auth_nested;
        }

        location /by_moved/ {
            alias %%TESTDIR%%/;
            auth_request /auth_moved;
        }

        location /by_403/ {
            alias %%TESTDIR%%/;
            auth_request /auth_403;
        }

        location /by_deny_and_deny/ {
            alias %%TESTDIR%%/;
            auth_request /auth_deny;
            deny all;
        }

        location /closed/ {
            alias %%TESTDIR%%/;
            deny all;
        }

        location /closed_basic/ {
            alias %%TESTDIR%%/;
            auth_basic "main";
        }

        location = /ssi.html {
            ssi on;
        }

        location /added/ {
            alias %%TESTDIR%%/;
            add_before_body /closed/part.html;
            add_after_body /closed_basic/part.html;
            addition_types *;
        }

        location /to_rewrite {
            rewrite ^ /closed/part.html;
        }

        location /to_index/ {
            alias %%TESTDIR%%/;
            index missing.html /closed/part.html;
        }

        location /to_try {
            try_files /missing /closed/part.html;
        }

        location /to_error {
            error_page 404 = /closed/part.html;
            return 404;
        }

        location /to_error_auth {
            auth_request /auth_deny;
            error_page 404 = /closed/part.html;
        }

        location /to_error_named {
            error_page 404 = @closed;
            return 404;
        }

        location /to_try_named {
            try_files /missing @closed;
        }

        location /to_named_basic {
            try_files /missing @closed_basic;
        }

        location /to_accel {
            proxy_pass http://127.0.0.1:8081/accel;
        }

        location @closed {
            deny all;
            proxy_pass http://127.0.0.1:8081;
        }

        location @closed_basic {
            auth_basic "main";
            proxy_pass http://127.0.0.1:8081;
        }

        location /any_deny/ {
            alias %%TESTDIR%%/;
            satisfy any;
            deny all;
            error_log %%TESTDIR%%/any_deny.log;
        }

        location /any_auth/ {
            alias %%TESTDIR%%/;
            satisfy any;
            auth_request /auth_403;
            error_log %%TESTDIR%%/any_auth.log;
        }

        location /any_passed/ {
            alias %%TESTDIR%%/;
            satisfy any;
            deny all;
            auth_request /auth_deny;
            error_log %%TESTDIR%%/any_passed.log;
        }

        location /any_401/ {
            alias %%TESTDIR%%/;
            satisfy any;
            deny all;
            auth_basic "main";
            error_log %%TESTDIR%%/any_401.log;
        }

        location /any_both/ {
            alias %%TESTDIR%%/;
            satisfy any;
            auth_basic "main";
            auth_request /auth_401;
        }

        location /any_both_passed/ {
            alias %%TESTDIR%%/;
            satisfy any;
            auth_basic "main";
            auth_request /auth_deny;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location = /204 {
            return 204;
        }

        location = /401 {
            add_header WWW-Authenticate 'Basic realm="one"' always;
            add_header WWW-Authenticate 'Basic realm="two"' always;
            return 401;
        }

        location = /403 {
            return 403;
        }

        location = /accel {
            add_header X-Accel-Redirect /closed/part.html;
            return 204;
        }
    }
}

END

$t->write_file('part.html', 'PART');
$t->write_file('page.html', 'PAGE');
$t->write_file('ssi.html', '[<!--#include virtual="/closed/part.html" -->]'
	. '[<!--#include virtual="/closed_basic/part.html" -->]');
$t->write_file('htpasswd', "u:{PLAIN}p\n");

$t->run();

is(status('/by_deny/page.html'), 200, 'auth_request to deny all');
is(status('/by_basic/page.html'), 200, 'auth_request to auth_basic');
is(status('/by_nested/page.html'), 200, 'auth_request to auth_request');
is(status('/by_moved/page.html'), 200,
	'auth_request rewritten to deny all');
like(http_get('/ssi.html'), qr/\[PART\]\[PART\]/,
	'ssi include of deny all and auth_basic');
like(http_get('/added/page.html'), qr/PARTPAGEPART/,
	'addition of deny all and auth_basic');

is(status('/closed/part.html'), 403, 'main request, deny all');
is(status('/closed_basic/part.html'), 401, 'main request, auth_basic');
is(status('/auth_deny'), 403, 'main request to the auth_request target');
is(status('/auth_nested'), 403, 'main request, auth_request');
is(status('/by_403/page.html'), 403, 'auth_request refuses');
is(status('/by_deny_and_deny/page.html'), 403,
	'main request, deny all beside auth_request');
is(status('/to_rewrite'), 403, 'main request, rewrite to deny all');
is(status('/to_index/'), 403, 'main request, index to deny all');
is(status('/to_try'), 403, 'main request, try_files to deny all');
is(status('/to_error'), 403, 'main request, error_page to deny all');
is(status('/to_error_auth'), 403,
	'main request, error_page to deny all after a subrequest');
is(status('/to_error_named'), 403,
	'main request, error_page to a named location with deny all');
is(status('/to_try_named'), 403,
	'main request, try_files to a named location with deny all');
is(status('/to_named_basic'), 401,
	'main request, try_files to a named location with auth_basic');
is(status('/to_accel'), 403, 'main request, X-Accel-Redirect to deny all');

is(status('/any_deny/page.html'), 403, 'satisfy any, deny all');
is(status('/any_auth/page.html'), 403, 'satisfy any, auth_request 403');
is(status('/any_passed/page.html'), 200, 'satisfy any, auth_request grants');
is(status('/any_401/page.html'), 401, 'satisfy any, deny all, auth_basic');

is(challenges('/any_both/page.html'),
	'Basic realm="main", Basic realm="one", Basic realm="two"',
	'satisfy any, challenges of each handler');
is(challenges('/any_both_passed/page.html'), '',
	'satisfy any, no challenge after a grant');

$t->stop();

is(forbidden($t->read_file('any_deny.log')), 1,
	'satisfy any, deny all is logged');
is(forbidden($t->read_file('any_auth.log')), 1,
	'satisfy any, auth_request 403 is logged');
is(forbidden($t->read_file('any_passed.log')), 0,
	'satisfy any, a grant is not logged');
is(forbidden($t->read_file('any_401.log')), 0,
	'satisfy any, a 401 is not logged');

sub status {
	my $r = http_get($_[0]) // '';
	return $r =~ m!^HTTP/1\.1 (\d+)! ? $1 : $r;
}

sub challenges {
	my $r = http_get($_[0]) // '';
	return join ', ', $r =~ /^WWW-Authenticate: (.*?)\x0d$/mg;
}

sub forbidden {
	my $n = () = $_[0] =~ /access forbidden by rule/g;
	return $n;
}
