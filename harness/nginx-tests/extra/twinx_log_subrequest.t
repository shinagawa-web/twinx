#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: log_subrequest, one of the
# tuning directives of #652 (task 2.2 of #651). With log_subrequest on at the
# level an auth_request subrequest ends at, the access log also gets a line
# for the subrequest, with the variables of the subrequest, written before the
# main request's line; log_subrequest at the main request's level does not
# matter. The tuning rows of twinx_tuning.t cannot read the access log, so it
# has a file of its own.
# Written in nginx-tests' style and checked against nginx 1.30.6.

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

my $t = Test::Nginx->new()->has(qw/http auth_request/)->plan(5);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format f '$uri $status $request_uri $request_method';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;
        access_log %%TESTDIR%%/a.log f;

        location /a/ {
            auth_request /yes;
        }
        location /b/ {
            auth_request /no;
        }
        location /c/ {
            log_subrequest on;
            auth_request /quiet;
        }
        location = /yes {
            log_subrequest on;
            return 204;
        }
        location = /no {
            log_subrequest on;
            return 401;
        }
        location = /quiet {
            return 204;
        }
    }
}

END

my $d = $t->testdir();

for my $n (qw/ a b c /) {
	mkdir "$d/$n";
	$t->write_file("$n/x.html", $n);
}

$t->run();

###############################################################################

like(http_get('/a/x.html?q=1'), qr/^HTTP\/1\.1 200 .*a$/s,
	'auth_request 204, let through');
like(http_get('/b/x.html'), qr/^HTTP\/1\.1 401 /, 'auth_request 401, denied');
like(http_get('/c/x.html'), qr/^HTTP\/1\.1 200 .*c$/s,
	'log_subrequest on at the main request only, let through');
like(http_head('/a/x.html'), qr/^HTTP\/1\.1 200 /, 'HEAD, let through');

$t->stop();

is($t->read_file('a.log'), <<'END', 'access log lines');
/yes 204 /a/x.html?q=1 GET
/a/x.html 200 /a/x.html?q=1 GET
/no 401 /b/x.html GET
/b/x.html 401 /b/x.html GET
/c/x.html 200 /c/x.html GET
/yes 204 /a/x.html HEAD
/a/x.html 200 /a/x.html HEAD
END

###############################################################################
