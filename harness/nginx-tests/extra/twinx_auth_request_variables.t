#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http auth_request rewrite map geo/)
	->plan(14);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $uri $kept {
        default  $uri;
    }

    map $uri $fresh {
        volatile;
        default  $uri;
    }

    geo $arg_ip $near {
        default  far;
        1.1.1.1  near;
    }

    add_header  X-V  "$v:$n:$1"  always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /set {
            set           $v  a;
            auth_request  /auth/204;
        }

        location ~ ^/named/(?<n>\w+)$ {
            auth_request  /auth/204;
        }

        location /401 {
            set           $v  a;
            auth_request  /auth/401;
        }

        location /403 {
            set           $v  a;
            auth_request  /auth/403;
        }

        location /500 {
            set           $v  a;
            auth_request  /auth/500;
        }

        location /page {
            set           $v  a;
            auth_request  /error;
        }

        location /asked {
            set               $v  a;
            auth_request      /auth/204;
            auth_request_set  $w  "$v$1";
            auth_request_set  $v  c;
            auth_request_set  $x  "$w$v";
            add_header        X-V  "$w:$v:$x"  always;
        }

        location /map {
            auth_request  /maps;
            add_header    X-V  "$kept:$fresh:$near"  always;
        }

        location /before {
            set           $w  "$kept:$fresh";
            auth_request  /maps;
            add_header    X-V  "$v"  always;
        }

        location ~ ^/auth/(?<n>204)$ {
            set     $v  b;
            return  204;
        }

        location ~ ^/auth/(?<n>401)$ {
            set     $v  b;
            return  401;
        }

        location ~ ^/auth/(?<n>403)$ {
            set     $v  b;
            return  403;
        }

        location ~ ^/auth/(?<n>500)$ {
            set     $v  b;
            return  500;
        }

        location /error {
            error_page  404  /missing;
            return      404;
        }

        location /missing {
            set     $v  d;
            return  204;
        }

        location /maps {
            set     $v  "$kept:$fresh:$near";
            return  204;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  again;

        set  $v  a;

        location / {
            set           $v  b;
            auth_request  /auth;
        }

        location /auth {
            return  204;
        }
    }
}

EOC

mkdir($t->testdir() . '/named');
$t->write_file($_, '') for qw!set named/one page asked map before again!;
$t->run();

is(value('/set'), 'b:204:', 'set in the auth location');
is(value('/named/one'), 'b:204:one', 'captures');

like(http_get('/401'), qr/ 401 /, '401');
is(value('/401'), 'b:401:', '401 - variables');
like(http_get('/403'), qr/ 403 /, '403');
is(value('/403'), 'b:403:', '403 - variables');
like(http_get('/500'), qr/ 500 /, '500');
is(value('/500'), 'b:500:', '500 - variables');

is(value('/page'), 'd::', 'error_page in the subrequest');
is(value('/asked'), 'b204:c:b204c', 'auth_request_set');
is(value('/map?ip=1.1.1.1'), '/maps:/map:far', 'map and geo');
is(value('/before'), '/before:/maps:far', 'map used before');
is(value('/again', 'again'), 'a::', 'set in the server');
is(value('/set'), 'b:204:', 'next request');

sub value {
	my ($uri, $host) = @_;
	$host = 'localhost' unless defined $host;
	my ($got) = http(<<EOF2) =~ /^X-V: (.*?)\x0d?$/m;
GET $uri HTTP/1.0
Host: $host

EOF2
	return $got;
}
