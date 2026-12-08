#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(8);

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
    }
}

END

mkdir $t->testdir() . '/var';
$t->write_file('var/index.html', 'index');

$t->run();

like(http_get('/var/index.html?pool=pool1'),
	qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aindex$/s, 'pool found');

for my $case ([ '?pool=nosuch', 'nosuch' ], [ '', '' ]) {
	my ($query, $name) = @$case;
	my $r = http_get("/var/index.html$query") // '';
	unlike($r, qr/^HTTP\/1\.1 200 /, "pool \"$name\" missing, no 200");
	is($r, '', "pool \"$name\" missing, closed without an answer");
}

like(http_get('/var/index.html?pool=pool1'),
	qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aindex$/s, 'pool found again');

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr/\[error\] .*thread pool "nosuch" not found/,
	'pool "nosuch" missing, logged');
like($log, qr/\[error\] .*thread pool "" not found/,
	'pool "" missing, logged');
