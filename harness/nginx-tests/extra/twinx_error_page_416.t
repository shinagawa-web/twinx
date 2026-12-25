#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)->plan(24);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=NAME:1m;
    proxy_cache_valid 200 1h;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_page 416 /e416.html;

        location / { }

        location /ok/ {
            alias %%TESTDIR%%/;
            error_page 416 =200 /e416.html;
        }

        location /named/ {
            alias %%TESTDIR%%/;
            add_header X-Plain a;
            add_header X-Always b always;
            error_page 416 @named;
        }

        location @named {
            add_header X-Named c always;
            return 418 "NAMED";
        }

        location /redirect/ {
            alias %%TESTDIR%%/;
            error_page 416 http://localhost/away;
        }

        location /cached/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache NAME;
            add_header X-Cache $upstream_cache_status always;
        }

        location /force/ {
            proxy_pass http://127.0.0.1:8081/plain/;
            proxy_force_ranges on;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / { }

        location /plain/ {
            alias %%TESTDIR%%/;
            max_ranges 0;
        }
    }
}

END

$t->write_file('t.html', 'x' x 1000);
$t->write_file('e416.html', 'MY 416 PAGE');
$t->run();

###############################################################################

my $range = qr!^Content-Range: bytes \*/1000\r?$!m;

page('static', get($t, '/t.html'));
page('cache miss', get($t, '/cached/t.html'));
get($t, '/cached/t.html', 'bytes=0-');
my $r = get($t, '/cached/t.html');
page('cache hit', $r);
like($r, qr/^X-Cache: HIT\r?$/m, 'cache hit - status');
page('force ranges', get($t, '/force/t.html'));

$r = get($t, '/ok/t.html');
like($r, qr/^HTTP\S+ 416 /, 'changed status - 416');
like($r, qr/<title>416 Requested Range Not Satisfiable/, 'changed status - built-in page');
like($r, qr!^Content-Range: bytes \*/11\r?$!m, 'changed status - content range');
unlike($r, $range, 'changed status - one content range');

$r = get($t, '/named/t.html');
like($r, qr/^HTTP\S+ 416 .*NAMED$/s, 'named location');
like($r, $range, 'named location - content range');
is(join(' ', $r =~ /^X-\w+: (\w)/mg), 'a b c', 'named location - added headers');

$r = get($t, '/redirect/t.html');
like($r, qr/^HTTP\S+ 302 /, 'redirect');
like($r, qr!^Location: http://localhost/away\r?$!m, 'redirect - location');
like($r, $range, 'redirect - content range');

$r = get($t, '/t.html', 'bytes=0-3');
like($r, qr/^HTTP\S+ 206 .*\r\n\r\nxxxx$/s, 'satisfiable');

###############################################################################

sub page {
	my ($name, $r) = @_;

	like($r, qr/^HTTP\S+ 416 /, "$name - 416");
	like($r, qr/\r\n\r\nMY 416 PAGE$/, "$name - page");
	like($r, $range, "$name - content range");
}

sub get {
	my ($t, $uri, $range) = @_;
	$range ||= 'bytes=5000-6000';

	return http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close
Range: $range

EOF
}

###############################################################################
