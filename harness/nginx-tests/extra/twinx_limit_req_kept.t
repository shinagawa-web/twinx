#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http limit_req/)->plan(3);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $arg_k  zone=one:64k  rate=1r/m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        keepalive_requests  1000;

        location / {
            root  %%TESTDIR%%;
            limit_req  zone=one;
        }
    }
}

END

$t->write_file('f', 'ok');
$t->run();

like(http_get('/f?k=first'), qr/200 OK/, 'first client passes');

my $others = join '', map {
	"GET /f?k=$_ HTTP/1.1\r\nHost: localhost\r\n"
	. ($_ == 300 ? "Connection: close\r\n" : '') . "\r\n"
} 1 .. 300;

my $passed = () = http($others) =~ /200 OK/g;
is($passed, 300, 'other clients pass');

like(http_get('/f?k=first'), qr/ 503 /, 'first client is still limited');
