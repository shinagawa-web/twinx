#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite map referer gzip proxy/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $arg_m $mapped {
        default          other;
        ~^(a+)+(?!b)$    bad;
        ~^a              later;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "root";
        }

        location ~ ^/l/(a+)+(?!b)$ {
            return 200 "matched";
        }

        location /rewrite/ {
            rewrite ^/rewrite/(a+)+(?!b)$ /x last;
            return 200 "after";
        }

        location /if/ {
            if ($arg_a ~ "^(a+)+(?!b)$") { return 200 "matched"; }
            return 200 "after";
        }

        location /ifnot/ {
            if ($arg_a !~ "^(a+)+(?!b)$") { return 200 "matched"; }
            return 200 "after";
        }

        location /map {
            return 200 $mapped;
        }

        location /referer {
            valid_referers ~^(a+)+(?!b)$;
            return 200 "[$invalid_referer]";
        }

        location /gzip {
            gzip on;
            gzip_min_length 0;
            gzip_types *;
            gzip_disable ^(a+)+(?!b)$;
            return 200 "plain";
        }

        location /redirect {
            proxy_pass http://127.0.0.1:8081;
            proxy_redirect ~^/(a+)+(?!b)$ /first;
            proxy_redirect ~^/a /second;
        }

        location /flags {
            proxy_pass http://127.0.0.1:8081;
            proxy_cookie_flags ~^(a+)+(?!b)$ secure;
        }

    }

    server {
        listen       127.0.0.1:8080;
        server_name  ~^(a+)+(?!b)$;

        location / {
            return 200 "named";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /redirect {
            absolute_redirect off;
            return 302 /$arg_a;
        }

        location /flags {
            add_header Set-Cookie $arg_a=1;
            return 200 "cookie";
        }

    }
}

EOF

$t->todo_alerts();
$t->run()->plan(14);

my $bad = 'a' x 60 . '!';

like(get("/l/$bad"), qr/^HTTP\S+ 500 /, 'location');
like(get('/l/aaa'), qr/matched$/, 'location, matched');
like(get("/rewrite/$bad"), qr/^HTTP\S+ 500 /, 'rewrite');
like(get("/if/?a=$bad"), qr/^HTTP\S+ 500 /, 'if');
like(get("/ifnot/?a=$bad"), qr/^HTTP\S+ 500 /, 'if, negative');
like(get("/map?m=$bad"), qr/other$/, 'map');
like(get('/referer', "Referer: http://$bad"), qr/\[\]$/, 'valid_referers');
like(get('/referer', 'Referer: http://xxxxxx'), qr/\[1\]$/, 'valid_referers, not matched');
like(get('/gzip', "Accept-Encoding: gzip\x0d\x0aUser-Agent: $bad"), qr/plain$/, 'gzip_disable');
like(get("/redirect?a=$bad"), qr!^Location: /second!m, 'proxy_redirect');
like(get("/flags?a=$bad"), qr/^HTTP\S+ 500 /, 'proxy_cookie_flags');
is(get('/', undef, $bad), '', 'server_name');
like(get('/', undef, 'aaa'), qr/named$/, 'server_name, matched');

$t->stop();

like($t->read_file('error.log'), qr!\[alert\].* pcre2_match\(\) failed: -47 on "/l/a+\!" using "!, 'alert');

sub get {
	my ($uri, $header, $host) = @_;
	$host = 'localhost' unless defined $host;
	$header = defined $header ? "$header\x0d\x0a" : '';
	my $r = http("GET $uri HTTP/1.1\x0d\x0aHost: $host\x0d\x0aConnection: close\x0d\x0a$header\x0d\x0a");
	return defined $r ? $r : '';
}
