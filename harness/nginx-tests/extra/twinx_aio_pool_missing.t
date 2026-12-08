#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(13);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

thread_pool pool1 threads=1;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location /var/ { aio threads=$arg_pool; }
        location /sendfile/ { sendfile on; aio threads=$arg_pool; }
    }
}

END

mkdir $t->testdir() . '/var';
$t->write_file('var/index.html', 'index');
mkdir $t->testdir() . '/sendfile';
$t->write_file('sendfile/index.html', 'index');

$t->run();

my $found = http_get('/var/index.html?pool=pool1');
like($found, qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aindex$/s, 'pool found');
my ($modified) = $found =~ /^Last-Modified: (.*)\x0d$/m;

like(http(<<EOR), qr/^HTTP\/1\.1 304 /, 'pool missing, not modified, 304');
GET /var/index.html?pool=nosuch HTTP/1.0
Host: localhost
If-Modified-Since: $modified

EOR

like(http(<<EOR), qr/^HTTP\/1\.1 416 /, 'pool missing, range not satisfiable, 416');
GET /var/index.html?pool=nosuch HTTP/1.0
Host: localhost
Range: bytes=1000-

EOR

for my $case ([ '?pool=nosuch', 'nosuch' ], [ '', '' ]) {
	my ($query, $name) = @$case;
	my $r = http_get("/var/index.html$query") // '';
	unlike($r, qr/^HTTP\/1\.1 200 /, "pool \"$name\" missing, no 200");
	is($r, '', "pool \"$name\" missing, closed without an answer");
}

like(http_get('/var/index.html?pool=pool1'),
	qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aindex$/s, 'pool found again');

like(http_get('/sendfile/index.html?pool=pool1'),
	qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aindex$/s, 'sendfile, pool found');

like(http_get('/sendfile/index.html?pool=sendfile'),
	qr/^HTTP\/1\.1 200 .*Content-Length: 5\x0d\x0a(?:.*\x0d\x0a)?\x0d\x0a$/s,
	'sendfile, pool missing, header without the body');

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr/\[error\] .*thread pool "nosuch" not found/,
	'pool "nosuch" missing, logged');
like($log, qr/\[error\] .*thread pool "" not found/,
	'pool "" missing, logged');
like($log, qr/\[error\] .*thread pool "sendfile" not found/,
	'sendfile, pool missing, logged');
