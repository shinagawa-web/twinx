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
	->has(qw/http addition auth_request mirror proxy rewrite ssi/)
	->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  mirror  "$uri:$role:$name";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;
        default_type text/html;

        set $level server;

        location = /auth {
            internal;
            proxy_pass http://127.0.0.1:8081;
            proxy_set_header X-Role $role;
        }

        location = /auth_name {
            internal;
            proxy_pass http://127.0.0.1:8081;
            proxy_set_header X-Role $name;
        }

        location = /set/admin {
            set $role admin;
            auth_request /auth;
            alias %%TESTDIR%%/ok.html;
        }

        location = /set/guest {
            set $role guest;
            auth_request /auth;
            alias %%TESTDIR%%/ok.html;
        }

        location = /set/none {
            auth_request /auth;
            alias %%TESTDIR%%/ok.html;
        }

        location ~ ^/named/(?<name>\w+)$ {
            auth_request /auth_name;
            alias %%TESTDIR%%/ok.html;
        }

        location ~ ^/mirror/(?<name>\w+)$ {
            set $role admin;
            mirror /mirrored;
            alias %%TESTDIR%%/ok.html;
        }

        location = /mirrored {
            internal;
            log_subrequest on;
            access_log %%TESTDIR%%/mirror.log mirror;
            return 204;
        }

        location ~ ^/ssi/(?<name>\w+)$ {
            set $role admin;
            set $level location;
            ssi on;
            alias %%TESTDIR%%/ssi.html;
        }

        location ~ ^/added/(?<name>\w+)$ {
            set $role admin;
            set $level location;
            add_after_body /shown;
            alias %%TESTDIR%%/ok.html;
        }

        location = /auth_set {
            auth_request /auth_given;
            auth_request_set $role $upstream_http_x_given;
            ssi on;
            alias %%TESTDIR%%/ssi.html;
        }

        location = /auth_given {
            internal;
            proxy_pass http://127.0.0.1:8081/given;
        }

        location = /shown {
            ssi on;
            alias %%TESTDIR%%/shown.html;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            if ($http_x_role = admin) {
                return 204;
            }
            return 403;
        }

        location = /given {
            add_header X-Given given;
            return 204;
        }
    }
}

END

$t->write_file('ok.html', 'ok');
$t->write_file('ssi.html', '<!--#include virtual="/shown" -->');
$t->write_file('shown.html', 'role=<!--#echo var="role" default="" -->;'
	. 'name=<!--#echo var="name" default="" -->;'
	. 'level=<!--#echo var="level" -->;');
$t->run();

###############################################################################

like(http_get('/set/admin'), qr/ 200 .*ok$/s, 'auth_request set');
like(http_get('/set/guest'), qr/ 403 /, 'auth_request set other');
like(http_get('/set/none'), qr/ 403 /, 'auth_request not set');
like(http_get('/named/admin'), qr/ 200 .*ok$/s, 'auth_request named capture');
like(http_get('/named/guest'), qr/ 403 /, 'auth_request named capture other');

like(http_get('/mirror/one'), qr/ 200 .*ok$/s, 'mirror');

my $r = http_get('/ssi/one');
like($r, qr/role=admin;/, 'ssi set');
like($r, qr/name=one;/, 'ssi named capture');
like($r, qr/level=server;/, 'ssi server set again');

like(http_get('/added/one'), qr/okrole=admin;name=one;level=server;/,
	'addition');
like(http_get('/auth_set'), qr/role=given;/, 'ssi auth_request_set');

$t->stop();

is($t->read_file('mirror.log'), "/mirrored:admin:one\n", 'mirror variables');

###############################################################################
