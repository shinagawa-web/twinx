#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy charset sub/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    charset_map src dst {
        61 62;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        default_type text/html;
        sub_filter a aa;

        location /proxy/ {
            source_charset src;
            charset dst;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /unbuffered/ {
            source_charset src;
            charset dst;
            proxy_buffering off;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /file/ {
            source_charset src;
            charset dst;
            alias %%TESTDIR%%/;
        }

        location /recoded/ {
            source_charset src;
            charset dst;
            sub_filter b X;
            alias %%TESTDIR%%/;
        }

        location /plain/ {
            proxy_pass http://127.0.0.1:8081/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        default_type text/html;

        location / {
            root %%TESTDIR%%;
        }
    }
}

EOF

$t->write_file('small', 'a');
$t->write_file('big', '-' x 100000 . 'a' . '-' x 100000);
$t->plan(10)->run();

is(http_content(http_get('/plain/small')), 'aa', 'no charset');

for my $where ('proxy', 'unbuffered', 'file') {
	is(http_content(http_get("/$where/small")), 'bb', "$where small");
	ok(http_content(http_get("/$where/big"))
		eq '-' x 100000 . 'bb' . '-' x 100000, "$where big");
}

is(http_content(http_get('/recoded/small')), 'b', 'recoded text not searched');

like(http_get('/proxy/small'), qr/^Content-Type: text\/html; charset=dst\x0d?$/m,
	'charset in the type');
unlike(http_get('/proxy/small'), qr/^Content-Length/m, 'no length');

###############################################################################
