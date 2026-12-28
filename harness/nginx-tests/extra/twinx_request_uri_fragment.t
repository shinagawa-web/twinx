#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(15);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_http_version 1.0;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /v {
            return 200 "[$request_uri|$uri|$args|$is_args|$arg_x]";
        }
        location /plain {
            proxy_pass http://127.0.0.1:8081;
        }
        location /uri {
            proxy_pass http://127.0.0.1:8081/new;
        }
        location /var {
            proxy_pass http://127.0.0.1:8081$request_uri;
        }
        location /rewritten {
            rewrite ^ /to break;
            proxy_pass http://127.0.0.1:8081;
        }
        location /named {
            try_files /none @named;
        }
        location @named {
            proxy_pass http://127.0.0.1:8081;
        }
        location /moved {
            rewrite ^/moved(.*) /v$1;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        return 200 "[$request]";
    }
}

EOF

$t->run();

is(body('/v?x=1#y'), '/v?x=1#y|/v|x=1|?|1', 'variables, arguments');
is(body('/v#y'), '/v#y|/v|||', 'variables, no arguments');
is(body('/v#y?x=1'), '/v#y?x=1|/v|||', 'variables, question mark in fragment');
is(body('/v%23a?x=1#y#z'), '/v%23a?x=1#y#z|/v#a|x=1|?|1', 'variables, escaped');
is(body('/v?#y'), '/v?#y|/v|||', 'variables, empty arguments');

is(body('/plain?x#y'), 'GET /plain?x#y HTTP/1.0', 'no uri');
is(body('/plain#y'), 'GET /plain#y HTTP/1.0', 'no uri, no arguments');
is(body('/uri/a?x#y'), 'GET /new/a?x HTTP/1.0', 'uri');
is(body('/uri/a#y'), 'GET /new/a HTTP/1.0', 'uri, no arguments');
is(body('/var?x#y'), 'GET /var?x#y HTTP/1.0', 'uri with variables');
is(body('/rewritten?x#y'), 'GET /to?x HTTP/1.0', 'rewrite break');
is(body('/named?x#y'), 'GET /named?x#y HTTP/1.0', 'named location');

is(body('/moved?x=1#y'), '/moved?x=1#y|/v|x=1|?|1', 'rewrite');
is(body('/moved#y?x=1'), '/moved#y?x=1|/v|||', 'rewrite, no arguments');
is(body('/v?x=1'), '/v?x=1|/v|x=1|?|1', 'no fragment');

sub body {
	my ($uri) = @_;
	my $r = http_get($uri) || '';
	return $r =~ /\x0d\x0a\x0d\x0a\[(.*)\]$/s ? $1 : $r;
}
