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
	->has(qw/http ssi addition auth_request mirror proxy limit_req limit_conn/)
	->plan(13);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $server_name  zone=ssi:1m       rate=1r/m;
    limit_req_zone  $server_name  zone=dry:1m       rate=1r/m;
    limit_req_zone  $server_name  zone=delay:1m     rate=30r/m;
    limit_req_zone  $server_name  zone=auth:1m      rate=1r/m;
    limit_req_zone  $server_name  zone=addition:1m  rate=1r/m;
    limit_req_zone  $server_name  zone=mirror:1m    rate=1r/m;
    limit_conn_zone $server_name  zone=conn:1m;
    limit_conn_zone $server_name  zone=page:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            ssi  on;
        }

        location /ssi/ {
            limit_req  zone=ssi;
            alias      %%TESTDIR%%/;
        }

        location /dry/ {
            limit_req          zone=dry;
            limit_req_dry_run  on;
            alias              %%TESTDIR%%/;
        }

        location /delay/ {
            limit_req  zone=delay  burst=10;
            alias      %%TESTDIR%%/;
        }

        location /conn/ {
            limit_conn  conn  1;
            limit_rate  4k;
            proxy_pass  http://127.0.0.1:8081/;
        }

        location /page/ {
            limit_conn  page  1;
            alias       %%TESTDIR%%/;
        }

        location /probe {
            limit_conn  page  1;
            alias       %%TESTDIR%%/part;
        }

        location /slow {
            proxy_pass  http://127.0.0.1:8081/part;
        }

        location /auth.html {
            auth_request  /auth;
            error_page    404 =200  /auth/part;
        }

        location /auth {
            limit_req  zone=auth;
            alias      %%TESTDIR%%/part;
        }

        location /auth/ {
            limit_req  zone=auth;
            alias      %%TESTDIR%%/;
        }

        location /addition.html {
            add_before_body  /addition/part;
            add_after_body   /addition/part;
        }

        location /addition/ {
            limit_req  zone=addition;
            alias      %%TESTDIR%%/;
        }

        location /mirror.html {
            mirror  /mirror/1;
            mirror  /mirror/2;
            mirror  /mirror/3;
        }

        location /mirror/ {
            limit_req  zone=mirror;
            alias      %%TESTDIR%%/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            limit_rate  4k;
        }
    }
}

END

$t->write_file('part', 'X' x 6000);
$t->write_file('addition.html', '-');
$t->write_file('mirror.html', 'main');
$t->write_file("$_.html", "<!--#include virtual=\"/$_/part\" -->" x 3)
	for qw/ssi dry delay conn/;
$t->write_file('page.html', '<!--#include virtual="/page/part" -->'
	. '<!--#include virtual="/slow" -->');
$t->run();

my $page = qr/\x0d\x0a\x0d\x0aX{18000}$/;

like(http_get('/ssi.html'), $page, 'includes count once');
like(http_get('/ssi/part'), qr/ 503 /, 'the page was counted');
like(http_get('/dry.html'), $page, 'dry run');
is(logged($t, 'dry run, excess'), 0, 'dry run counts once');
like(http_get('/dry/part'), qr/ 200 /, 'dry run of another request');
is(logged($t, 'dry run, excess'), 1, 'dry run counted the page');

http_get('/delay/part');
like(http_get('/delay.html'), $page, 'delayed');
is(logged($t, 'delaying request'), 1, 'delayed once');

like(http_get('/conn.html'), $page, 'connections count once');

my $s = http_get('/page.html', start => 1);
select undef, undef, undef, 0.3;
like(http_get('/probe'), qr/ 503 /, 'connection held until the page ends');
1 while $s->sysread(my $data, 65536);

like(http_get('/auth.html'), qr/ 200 .*X{6000}$/s, 'auth_request');
like(http_get('/addition.html'), qr/X{6000}-X{6000}$/, 'addition');

http_get('/mirror.html');
$t->stop();
is(logged($t, 'zone "mirror"'), 0, 'mirror');

sub logged {
	my ($t, $text) = @_;
	return scalar grep { index($_, $text) >= 0 }
		split /\n/, $t->read_file('error.log');
}
