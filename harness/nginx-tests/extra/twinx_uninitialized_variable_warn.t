#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# uninitialized_variable_warn: a variable that "set" declares, read before it
# has a value, makes nginx log at warn 'using uninitialized "NAME" variable'
# (ngx_http_rewrite_module.c, ngx_http_rewrite_var) once a request, as the
# empty value it gives the variable is kept for the request. With the
# directive off, nothing is logged, and the empty value is kept all the same,
# so a later read in the same request is not warned of even where it is on.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(6);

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

        location /set {
            error_log %%TESTDIR%%/set.log warn;
            set $a 1;
            return 200 "a=$a";
        }

        location /on {
            error_log %%TESTDIR%%/on.log warn;
            return 200 "a=$a";
        }

        location /twice {
            error_log %%TESTDIR%%/twice.log warn;
            return 200 "a=$a b=$a";
        }

        location /off {
            error_log %%TESTDIR%%/off.log warn;
            uninitialized_variable_warn off;
            return 200 "a=$a";
        }

        location /rewrite_off {
            error_log %%TESTDIR%%/rewrite.log warn;
            uninitialized_variable_warn off;
            rewrite ^ /rewrite_on?a=$a last;
        }

        location /rewrite_on {
            error_log %%TESTDIR%%/rewrite.log warn;
            return 200 "a=$a";
        }
    }
}

END

$t->run();

###############################################################################

like(http_get('/set'), qr/a=1/, 'set variable');
http_get('/on');
http_get('/twice');
http_get('/off');
http_get('/rewrite_off');

$t->stop();

unlike($t->read_file('set.log'), qr/uninitialized/, 'no warn once set');
like($t->read_file('on.log'),
	qr/\[warn\] .*using uninitialized "a" variable, client: 127\.0\.0\.1, server: localhost, request: "GET \/on HTTP\/1\.0", host: "localhost"/,
	'warn of an uninitialized variable');
my @twice = $t->read_file('twice.log') =~ /using uninitialized "a" variable/g;
is(scalar @twice, 1, 'warned once a request');
unlike($t->read_file('off.log'), qr/uninitialized/, 'no warn when off');
unlike($t->read_file('rewrite.log'), qr/uninitialized/,
	'no warn of a value kept while off');

###############################################################################
