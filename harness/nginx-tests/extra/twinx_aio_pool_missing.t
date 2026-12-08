#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi addition/)->plan(18);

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
        location /ssi/ { ssi on; }
        location /add/ { add_before_body /addpool/index.html; }
        location /addpool/ { alias %%TESTDIR%%/var/; aio threads=$uri; }
    }
}

END

mkdir $t->testdir() . '/var';
$t->write_file('var/index.html', 'index');
mkdir $t->testdir() . '/sendfile';
$t->write_file('sendfile/index.html', 'index');
mkdir $t->testdir() . '/ssi';
$t->write_file('ssi/found.html',
	'x<!--# include virtual="/var/index.html?pool=pool1" -->y');
$t->write_file('ssi/missing.html',
	'x<!--# include virtual="/var/index.html?pool=ssi" -->y');
mkdir $t->testdir() . '/add';
$t->write_file('add/index.html', 'body');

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

like(http_get('/ssi/found.html'), qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0axindexy$/s,
	'ssi include, pool found');
is(http_get('/ssi/missing.html') // '', '',
	'ssi include, pool missing, closed without an answer');
is(http_get('/add/index.html') // '', '',
	'addition, pool missing, closed without an answer');

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr/\[error\] .*thread pool "nosuch" not found/,
	'pool "nosuch" missing, logged');
like($log, qr/\[error\] .*thread pool "" not found/,
	'pool "" missing, logged');
like($log, qr/\[error\] .*thread pool "sendfile" not found/,
	'sendfile, pool missing, logged');
like($log, qr/\[error\] .*thread pool "ssi" not found/,
	'ssi include, pool missing, logged');
like($log, qr/\[error\] .*thread pool "\/addpool\/index\.html" not found/,
	'addition, pool missing, logged');
