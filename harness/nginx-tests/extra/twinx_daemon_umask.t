#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http dav proxy cache unix/)->plan(26);

my $conf = <<'EOC';

%%TEST_GLOBALS%%

daemon on;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  levels=1:2  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        listen       unix:%%TESTDIR%%/first.sock;
        # more
        server_name  localhost;

        access_log   %%TESTDIR%%/access.log;

        location / {
            dav_methods PUT MKCOL COPY MOVE;
            dav_access group:rw all:r;
            create_full_put_path on;
        }

        location /all/ {
            dav_methods PUT MKCOL COPY MOVE;
            dav_access group:rw all:rw;
            create_full_put_path on;
        }

        location /store/ {
            proxy_pass http://127.0.0.1:8081/t?;
            proxy_store on;
            proxy_store_access group:rw all:rw;
        }

        location /cached {
            proxy_pass http://127.0.0.1:8081/t?;
            proxy_cache NAME;
            proxy_cache_valid any 1m;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
        root         %%TESTDIR%%;
    }
}

EOC

$t->write_file_expand('nginx.conf', $conf);

my $d = $t->testdir();

$t->write_file('t', 'body');
mkdir "$d/all";
mkdir "$d/tree";
$t->write_file('tree/f', 'body');
chmod 0777, "$d/all", "$d/tree";
chmod 0666, "$d/t", "$d/tree/f";

umask 022;
$t->run();

like(request('MKCOL', '/made/'), qr/ 201 /, 'MKCOL');
is(mode("$d/made"), '775', 'directory of MKCOL');
request('MKCOL', '/all/made/');
is(mode("$d/all/made"), '777', 'directory of MKCOL, group:rw all:rw');

like(request('PUT', '/a/b/f', 'body'), qr/ 201 /, 'PUT');
is(mode("$d/a"), '775', 'directory of create_full_put_path');
is(mode("$d/a/b"), '775', 'directory of create_full_put_path, second');
is(mode("$d/a/b/f"), '664', 'file of PUT');

like(request('COPY', '/t', '', '/copied'), qr/ 204 /, 'COPY');
is(mode("$d/copied"), '666', 'file of COPY');
request('COPY', '/tree/', '', '/trees/');
is(mode("$d/trees"), '777', 'directory of COPY');
is(mode("$d/trees/f"), '666', 'file in a directory of COPY');

like(http_get('/store/s/f'), qr/body$/, 'proxy_store');
is(appeared("$d/store/s/f"), '666', 'file of proxy_store');
is(mode("$d/store/s"), '777', 'directory of proxy_store');

like(http_get('/cached'), qr/body$/, 'proxy_cache');
my $file = cached($d);
is(mode($file), '600', 'cache file');
is(mode($file =~ s!/[^/]+$!!r), '700', 'cache directory, second level');
is(mode($file =~ s!/[^/]+/[^/]+$!!r), '700', 'cache directory, first level');
is(mode("$d/cache"), '700', 'cache directory');

is(join(' ', map { mode("$d/${_}_temp") } qw/client_body proxy/), '700 700',
	'temporary directories');

is(mode("$d/nginx.pid"), '644', 'pid');
is(mode("$d/error.log"), '644', 'error log');
is(mode("$d/access.log"), '644', 'access log');
is(mode("$d/first.sock"), '666', 'unix socket');

$conf =~ s!# more!listen unix:%%TESTDIR%%/second.sock;!;
$t->write_file_expand('nginx.conf', $conf);
kill 'HUP', pid($t);

is(appeared("$d/second.sock"), '666', 'unix socket of a reload');

$t->stop();

for (1 .. 50) {
	last unless -e "$d/nginx.pid";
	select undef, undef, undef, 0.1;
}

ok(!-e "$d/nginx.pid", 'stopped');

sub request {
	my ($method, $uri, $body, $to) = @_;
	$body = '' unless defined $body;
	my $length = length $body;
	my $destination = defined $to ? "Destination: $to\r\n" : '';
	return http("$method $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n${destination}"
		. ($length ? "Content-Length: $length\r\n" : '') . "\r\n$body");
}

sub pid {
	my ($t) = @_;
	my $pid = $t->read_file('nginx.pid');
	chomp $pid;
	return $pid;
}

sub cached {
	my ($d) = @_;
	for (1 .. 50) {
		my ($file) = glob "$d/cache/*/*/*";
		return $file if defined $file;
		select undef, undef, undef, 0.1;
	}
	return '';
}

sub appeared {
	my ($file) = @_;
	for (1 .. 50) {
		last if -e $file;
		select undef, undef, undef, 0.1;
	}
	select undef, undef, undef, 0.1;
	return mode($file);
}

sub mode {
	my ($file) = @_;
	my @stat = stat $file or return 'none';
	return sprintf '%o', $stat[2] & 0777;
}
