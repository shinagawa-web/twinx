#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite unix/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set $h 127.0.0.1;
        set $u u;

        location /args {
            proxy_pass http://$h:8081?$args;
        }
        location /fixed {
            proxy_pass http://$h:8081?a=b;
        }
        location /slash {
            proxy_pass http://$h:8081?a=/b/c;
        }
        location /path {
            proxy_pass http://$h:8081/x?$args;
        }
        location /none {
            proxy_pass http://$h:8081;
        }
        location /group {
            proxy_pass http://$u?$args;
        }
        location /unix {
            proxy_pass http://unix:%%TESTDIR%%/$u.sock:?$args;
        }
        location /six {
            proxy_pass http://[::1]:8081?$args;
        }
    }

    server {
        listen       127.0.0.1:8081;
        listen       unix:%%TESTDIR%%/u.sock;
        server_name  localhost;

        location / {
            add_header X-Request "$request_method $request_uri";
            return 204;
        }
    }
}

END

$t->run();

is(line($t, '/args/p?q=1'), 'GET /?q=1', 'arguments');
is(line($t, '/args/p'), 'GET /?', 'empty arguments');
is(line($t, '/fixed?q=1'), 'GET /?a=b', 'fixed arguments');
is(line($t, '/slash'), 'GET /?a=/b/c', 'slash in the arguments');
is(line($t, '/path?q=1'), 'GET /x?q=1', 'path and arguments');
is(line($t, '/none?q=1'), 'GET /none?q=1', 'no arguments and no path');
is(line($t, '/group?q=1'), 'GET /?q=1', 'upstream block');
is(line($t, '/unix?q=1'), 'GET /?q=1', 'unix socket');
is(line($t, '/six?q=1'), '500', 'IPv6 address');

sub line {
	my ($t, $uri) = @_;
	my $r = http_get($uri) || '';
	return $1 if $r =~ /^X-Request: (.*?)\x0d$/m;
	return $r =~ m!^HTTP/\S+ (\d+)! ? $1 : $r;
}
