#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http autoindex/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

worker_rlimit_nofile 40;

events {
    worker_connections 128;
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%/www;

        error_log %%TESTDIR%%/info.log info;
        error_log %%TESTDIR%%/crit.log crit;

        location / {
            autoindex on;
        }

        location /cached/ {
            autoindex on;
            open_file_cache max=10;
            open_file_cache_errors on;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/www");
mkdir("$d/www/$_") for qw/dir closed cached/;
mkdir("$d/www/cached/$_") for qw/gone file/;
chmod(0300, "$d/www/closed");

$t->run()->plan(12);

like(http_get('/dir/'), qr/ 200 .*Index of/s, 'directory');

like(http_get('/closed/'), qr/^HTTP\S+ 403 /, 'EACCES');

like(http_get("/cached/$_/"), qr/ 200 /, "$_ cached") for qw/gone file/;
rmdir("$d/www/cached/$_") for qw/gone file/;
$t->write_file('www/cached/file', '');
like(http_get('/cached/gone/'), qr/^HTTP\S+ 404 /, 'ENOENT');
like(http_get('/cached/file/'), qr/^HTTP\S+ 404 /, 'ENOTDIR');

my $s = http("GET /dir/ HTTP/1.0\r\n", start => 1);
my @held = map {
	IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port(8080))
		or die "connect: $!";
} 1 .. 45;
select undef, undef, undef, 0.5;
like(http("\r\n", socket => $s), qr/^HTTP\S+ 500 /, 'EMFILE');
@held = ();

$t->stop();

is(levels($t, 'info.log', 'closed', 13), 'error', 'EACCES level');
is(levels($t, 'info.log', 'cached/gone', 2), 'error', 'ENOENT level');
is(levels($t, 'info.log', 'cached/file', 20), 'error', 'ENOTDIR level');
is(levels($t, 'info.log', 'dir', 24), 'crit', 'EMFILE level');
is(levels($t, 'crit.log', 'dir', 24), 'crit', 'EMFILE in a log at crit');

sub levels {
	my ($t, $log, $dir, $errno) = @_;
	my $path = $t->testdir() . "/www/$dir";
	return join ' ', $t->read_file($log) =~
		m! \[(\w+)\] \S+ (?:\*\d+ )?opendir\(\) "\Q$path\E/?" failed \($errno: !g;
}
