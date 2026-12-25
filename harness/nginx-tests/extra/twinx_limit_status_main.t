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
	->has(qw/http ssi auth_request limit_req limit_conn/)
	->plan(6);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $server_name  zone=req:1m   rate=1r/m;
    limit_req_zone  $server_name  zone=auth:1m  rate=1r/m;
    limit_conn_zone $server_name  zone=conn:1m;

    log_format  status  '$uri $limit_req_status $limit_conn_status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log         %%TESTDIR%%/status.log  status;
        log_subrequest     on;

        location / {
            ssi  on;
        }

        location /limited/ {
            limit_req   zone=req;
            limit_conn  conn  1;
            alias       %%TESTDIR%%/;
        }

        location /auth.html {
            auth_request  /auth;
        }

        location /auth {
            limit_req  zone=auth;
            alias      %%TESTDIR%%/part;
        }
    }
}

END

$t->write_file('part', 'X');
$t->write_file('auth.html', 'auth');
$t->write_file('plain.html', '<!--#include virtual="/part" -->');
$t->write_file('page.html', '<!--#include virtual="/limited/part" -->'
	. '<!--#include virtual="/part" -->');
$t->run();

http_get("/$_.html") for qw/plain page auth auth/;

$t->stop();

is(logged($t, '/plain.html'), '- -', 'no limit');
is(logged($t, '/page.html'), 'PASSED PASSED', 'main request');
is(logged($t, '/limited/part'), 'PASSED PASSED', 'limited subrequest');
is(logged($t, '/part'), '- -, PASSED PASSED', 'subrequest without a limit');
is(logged($t, '/auth.html'), 'PASSED -, REJECTED -', 'main, auth_request');
is(logged($t, '/auth'), 'PASSED -, REJECTED -', 'auth_request');

sub logged {
	my ($t, $uri) = @_;
	return join ', ', map { /^\Q$uri\E (.*)$/ ? $1 : () }
		split /\n/, $t->read_file('status.log');
}
