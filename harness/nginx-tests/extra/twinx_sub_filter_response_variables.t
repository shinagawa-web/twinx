#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http charset map proxy rewrite ssi sub/)
	->plan(15);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types { text/css css; text/html html; }

    map $sent_http_content_type $kind {
        default   other;
        text/css  css;
    }

    map $sent_http_x_up $gone {
        default  '';
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        sub_filter_types text/css;
        sub_filter TYPE '[$sent_http_content_type|$status|$sent_http_x_up|$kind]';
        sub_filter 'S$status' HIT;

        location / { }
        location /up/ { proxy_pass http://127.0.0.1:8081/; }
        location /return { default_type text/css; return 200 'TYPE S200'; }
        location /missing { default_type text/css; return 404 'TYPE S404'; }

        location /added/ {
            alias %%TESTDIR%%/;
            add_header X-Up add;
            sub_filter 'X$sent_http_x_up' '<$sent_http_x_up>';
        }

        location /length/ {
            alias %%TESTDIR%%/;
            sub_filter TYPE '[$sent_http_content_length|$sent_http_last_modified]';
        }

        location /charset/ {
            alias %%TESTDIR%%/;
            charset utf-8;
            sub_filter TYPE '[$sent_http_content_type]';
        }

        location /pattern/ {
            alias %%TESTDIR%%/;
            charset utf-8;
            sub_filter 'P$sent_http_content_type.' HIT;
        }

        location /empty/ {
            alias %%TESTDIR%%/;
            sub_filter $gone HIT;
        }

        location /empty/up/ {
            proxy_pass http://127.0.0.1:8081/;
            sub_filter $gone HIT;
        }

        location /ssi/ { alias %%TESTDIR%%/; ssi on; sub_filter_types text/none; sub_filter none none; }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        add_header X-Up yes;
    }
}

EOC

$t->write_file('a.css', 'TYPE S200 S000');
$t->write_file('a.html', 'TYPE S200 S000');
$t->write_file('x.html', 'Xadd');
$t->write_file('p.html', 'Ptext/html. Ptext/html; charset=utf-8.');
$t->write_file('big.css', 'TYPE S200' . ('x' x 200000));
$t->write_file('i.html', '<!--#include virtual="/a.css" -->');
$t->run();

is(body('/a.css'), '[text/css|200||css] HIT S000', 'file');
is(body('/a.html'), '[text/html|200||other] HIT S000', 'file, other type');
like(body('/big.css'), qr/^\[text\/css\|200\|\|css\] HITx+$/, 'large file');
is(body('/up/a.css'), '[text/css|200|yes|css] HIT S000', 'proxied');
like(body('/up/big.css'), qr/^\[text\/css\|200\|yes\|css\] HITx+$/,
	'proxied, large');
is(body('/return'), '[text/css|200||css] HIT', 'return');
is(body('/missing'), '[text/css|404||css] HIT', 'return 404');
is(body('/added/x.html'), '<add>', 'after add_header');
is(body('/length/a.css'), '[|] S200 S000', 'length and time cleared');
is(body('/charset/a.html'), '[text/html; charset=utf-8] S200 S000',
	'value after charset');
is(body('/pattern/p.html'), 'HIT Ptext/html; charset=utf-8.',
	'pattern before charset');
is(body('/ssi/i.html'), '[text/css|200||css] HIT S000', 'subrequest');

my $r = http_get('/empty/a.css');
like($r, qr/^Content-Length: 14\r.*^TYPE S200 S000$/ms, 'empty pattern');
$r = http_get('/empty/up/a.css');
like($r, qr/^Content-Length: 14\r.*^TYPE S200 S000$/ms,
	'empty pattern, proxied');
like($r, qr/^Last-Modified: /m, 'empty pattern keeps Last-Modified');

sub body {
	my ($uri) = @_;
	return http_get($uri) =~ /\r\n\r\n(.*)\z/s ? $1 : '';
}
