#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache stream stream_return/)
	->plan(16)->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    log_format port $server_port;

    server {
        listen      127.0.0.1:8082;
        return      ok;
        access_log  %%TESTDIR%%/stream_$protocol.log port;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=NAME:1m;

    log_format uri $uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/access.log uri;
        access_log %%TESTDIR%%/kept.log uri;
        access_log %%TESTDIR%%/method_$request_method.log uri;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_valid any 1s;
            proxy_cache_revalidate on;
            add_header X-C $upstream_cache_status always;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
        root         %%TESTDIR%%;
    }
}

EOC

my $d = $t->testdir();

$t->write_file('t', 'body');
$t->write_file('kept.log', '');
chmod 0640, "$d/kept.log";

umask 0;
$t->run();

like(http_get('/t'), qr/X-C: MISS/, 'first request');
is(stream('127.0.0.1:' . port(8082))->read(), 'ok', 'stream answer');
is(mode(glob "$d/cache/*"), '600', 'cache file');

select undef, undef, undef, 2.1;

like(http_get('/t'), qr/X-C: REVALIDATED/, 'revalidated');
is(mode(glob "$d/cache/*"), '600', 'cache file after REVALIDATED');

is(mode("$d/nginx.pid"), '644', 'pid');
is(mode("$d/error.log"), '644', 'error log');
is(mode("$d/access.log"), '644', 'access log');
is(mode("$d/method_GET.log"), '644', 'access log with a variable');
is(appeared("$d/stream_TCP.log"), '644', 'stream log with a variable');
is(mode("$d/kept.log"), '640', 'log that was there');

rename "$d/$_.log", "$d/$_.old" for qw/error access/;

my $pid = $t->read_file('nginx.pid');
chomp $pid;
kill 'USR1', $pid;

is(appeared("$d/access.log"), '644', 'access log reopened');
is(appeared("$d/error.log"), '644', 'error log reopened');
is(mode("$d/access.old"), '644', 'access log moved');
is(mode("$d/kept.log"), '640', 'log that was there, reopened');
is(mode("$d/nginx.pid"), '644', 'pid after the reopening');

sub appeared {
	my ($file) = @_;
	for (1 .. 50) {
		last if -e $file;
		select undef, undef, undef, 0.1;
	}
	return mode($file);
}

sub mode {
	my ($file) = @_;
	my @stat = stat $file or return 'none';
	return sprintf '%o', $stat[2] & 0777;
}
