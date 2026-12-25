#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map proxy rewrite ssi/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types { text/html html; }

    map $sent_http_content_type $kind {
        default    other;
        text/html  html;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        ssi on;

        location / { add_header X-Up add; }
        location /up/ { proxy_pass http://127.0.0.1:8081/; }
        location /missing { error_page 404 /echo.html; return 404; }
        location /args { return 200 $args; }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        add_header X-Up yes;
    }
}

EOF

my $echo = join '|', map { "<!--#echo var=\"$_\" default=\"\" -->" }
	qw/status sent_http_content_type sent_http_x_up kind
	sent_http_content_length sent_http_last_modified upstream_status/;

$t->write_file('echo.html', $echo);
$t->write_file('if.html', '<!--#if expr="$status = 200" -->yes'
	. '<!--#else -->no<!--#endif -->');
$t->write_file('set.html', '<!--#set var="v" value="s$status$sent_http_x_up" -->'
	. '<!--#echo var="v" -->');
$t->write_file('uri.html',
	'<!--#include virtual="/args?a=$status$sent_http_x_up" -->');
$t->write_file('nested.html', '<!--#include virtual="/if.html" -->');
$t->run();

is(body('/echo.html'), '200|text/html|add|html|||', 'echo, file');
is(body('/up/echo.html'), '200|text/html|yes|html|||200', 'echo, proxied');
like(body('/missing'), qr!^404\|text/html\|!, 'echo, error page');
is(body('/if.html') . body('/up/if.html'), 'yesyes', 'if');
is(body('/set.html'), 's200add', 'set');
is(body('/uri.html'), 'a=200add', 'include, file');
is(body('/up/uri.html'), 'a=200yes', 'include, proxied');
is(body('/nested.html'), 'yes', 'if in an included page');

sub body {
	my ($uri) = @_;
	return http_get($uri) =~ /\r\n\r\n(.*)\z/s ? $1 : '';
}
