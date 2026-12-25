#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite map/)->plan(17);

my ($dot, $slash, $cr, $lf) = map { "\xf4\x8f\xbc$_" } "\xae", "\xaf", "\x8d", "\x8a";
my $last = "\xf4\x8f\xbf\xbf";

my $conf = <<'END';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format bytes escape=none '$request_uri|$uri|$http_x_probe';

    map $arg_m $mapped {
        default  none;
        DOTDOT   LAST;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            add_header X-Echo "[$http_x_probe]";
        }

        location /preSLASH/ {
            return 200 "prefix|$uri|LAST\n";
        }

        location ~ ^/re/(.+)$ {
            set $kept $1;
            return 200 "regex|$1|$kept\n";
        }

        location ~ ^/lit/DOT$ {
            return 200 "literal|$uri\n";
        }

        location /map {
            return 200 "map|$mapped\n";
        }

        location /to {
            return 302 /LAST;
        }

        location /pass/ {
            access_log %%TESTDIR%%/bytes.log bytes;
            proxy_set_header X-Set "$http_x_probe";
            proxy_pass http://127.0.0.1:8081;
        }

        location /uri/ {
            proxy_pass http://127.0.0.1:8081/new/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header X-Back "$http_x_probe";
            return 200 "up|$request_uri|$http_x_probe|$http_x_set|\n";
        }
    }
}

END

$conf =~ s/DOTDOT/$dot$dot/g;
$conf =~ s/DOT\b/$dot/g;
$conf =~ s/preSLASH/pre$slash/g;
$conf =~ s/LAST/$last/g;

$t->write_file_expand('nginx.conf', $conf);

mkdir($t->testdir() . "/d$slash");
$t->write_file("file$dot", 'SEE-DOT');
$t->write_file("d$slash/index.html", 'SEE-INDEX');
$t->write_file('file.', 'OTHER');
$t->write_file("n\xff$dot", 'SEE-MIXED');

$t->run();

like(get("/file$dot"), qr/ 200 .*SEE-DOT$/s, 'static file');
like(get('/file%F4%8F%BC%AE'), qr/ 200 .*SEE-DOT$/s, 'static file escaped');
like(get("/d$slash/"), qr/ 200 .*SEE-INDEX$/s, 'index of a directory');
like(get("/n%FF$dot"), qr/ 200 .*SEE-MIXED$/s, 'static file mixed');
like(get("/file$last"), qr/ 404 /, 'no file');

like(get("/pre$slash/a"), qr/\x0aprefix\|\/pre$slash\/a\|$last\x0a$/, 'location prefix');
like(get('/pre%F4%8F%BC%AF/a'), qr/\x0aprefix\|\/pre$slash\/a\|/, 'location prefix escaped');
unlike(get('/pre//a'), qr/prefix/, 'location prefix not a slash');

like(get("/re/a$dot\xff$last"), qr/\x0aregex\|a$dot\xff$last\|a$dot\xff$last\x0a$/, 'regex capture and set');
like(get("/lit/$dot"), qr/\x0aliteral\|\/lit\/$dot\x0a$/, 'regex with the character');
like(get("/map?m=$dot$dot"), qr/\x0amap\|$last\x0a$/, 'map');
like(get('/to'), qr/^Location: \S*\/$last\x0d$/m, 'redirect');

like(get('/file.', "a$cr$lf\xff$last"), qr/^X-Echo: \[a$cr$lf\xff$last\]\x0d$/m, 'header field');

my $r = get("/pass/$dot$slash", "b$cr$lf");
like($r, qr/\x0aup\|\/pass\/$dot$slash\|b$cr$lf\|b$cr$lf\|\x0a$/, 'proxy_pass');
like($r, qr/^X-Back: b$cr$lf\x0d$/m, 'proxied answer header');

like(get("/uri/$dot$dot"), qr/\x0aup\|\/new\/(?:$dot$dot|(?:%F4%8F%BC%AE){2})\|/i, 'proxy_pass with a uri');

$t->stop();

is($t->read_file('bytes.log'), "/pass/$dot$slash|/pass/$dot$slash|b$cr$lf\n", 'log with escape=none');

sub get {
	my ($uri, $probe) = @_;
	return http("GET $uri HTTP/1.0\r\nHost: localhost\r\n"
		. (defined $probe ? "X-Probe: $probe\r\n" : '') . "\r\n");
}
