#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: options twinx accepts but
# does not carry out (no-ops). Each row of the tables below is one such option:
# a location, or for a listen parameter a server of its own, that sets it, and
# requests to it. The same file runs on nginx and on twinx, and each response
# must be what nginx gives (status, the headers compared, body). Passing on
# nginx shows the expected values are right; passing on twinx shows the option
# changes nothing a client sees.
# docs/directives.md lists these no-ops with their reasons.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/);

# each row: the option, the location's own directives, and the files it is
# requested for; the location is /<n>/ for the row's index n, and every file
# is in each location's directory

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

my @rows = (
	'access_log buffer= flush=',
		'access_log %%TESTDIR%%/buffered.log combined buffer=64k flush=1h;',
		[qw/ small.html large.html /],
	'postpone_output',
		'postpone_output 64k;',
		[qw/ small.html large.html /],
	'output_buffers',
		'sendfile off; output_buffers 1 1k;',
		[qw/ small.html large.html /],
	# each file twice: a MISS, then a HIT from the cache
	'proxy_cache_path use_temp_path=off',
		'proxy_pass http://127.0.0.1:8081; proxy_cache OFF;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
	'proxy_cache_path use_temp_path=on',
		'proxy_pass http://127.0.0.1:8081; proxy_cache ON;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
	# the backend answers /<n>/echo with the X-Body header, which is the
	# $request_body of the POST requests below
	'client_body_in_single_buffer',
		'client_body_in_single_buffer on; client_body_buffer_size 1k;'
		. ' proxy_set_header X-Body $request_body;'
		. ' proxy_pass http://127.0.0.1:8081;',
		[qw/ small.html large.html /],
	# the hash sizes are set in http, connection_pool_size in the server
	# with the names requested below
	'server_names_hash_*, connection_pool_size',
		'',
		[qw/ small.html large.html /],
);

# listen parameters, each in a server on a port of its own: the option, the
# parameters and the port; the row's files are requested from that server

my @listens = (
	'listen reuseport', 'reuseport', 8082,
	'listen deferred', 'deferred', 8083,
	'listen so_keepalive=', 'so_keepalive=30m::10', 8084,
	'listen rcvbuf= sndbuf=', 'rcvbuf=8k sndbuf=8k', 8085,
	'listen fastopen=', 'fastopen=10', 8086,
	'listen multipath', 'multipath', 8087,
	'listen bind', 'bind', 8088,
);

my ($locations, $servers, @cases, %index) = ('', '');
for (my $n = 0; $n < @rows / 3; $n++) {
	my ($name, $conf, $uris) = @rows[3 * $n .. 3 * $n + 2];
	$index{$name} = $n;
	$locations .= "        location /$n/ { $conf }\n";
	push @cases, [ $name, 8080, map { "/$n/$_" } @$uris ];
}
for (my $i = 0; $i < @listens / 3; $i++) {
	my ($name, $params, $port) = @listens[3 * $i .. 3 * $i + 2];
	my $n = @cases;
	$index{$name} = $n;
	$servers .= "    server { listen 127.0.0.1:$port $params; root %%TESTDIR%%; }\n";
	push @cases, [ $name, $port, map { "/$n/$_" } qw/ small.html large.html / ];
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache_off keys_zone=OFF:1m use_temp_path=off;
    proxy_cache_path %%TESTDIR%%/cache_on keys_zone=ON:1m use_temp_path=on;

    server_names_hash_bucket_size 128;
    server_names_hash_max_size 1024;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }

    server {
        listen       127.0.0.1:8080;
        server_name  names.example www.names.example *.wild.names.example
                     a-rather-long-server-name-for-the-hash.names.example;

        connection_pool_size 512;

        root %%TESTDIR%%;
        add_header X-Server names;
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        root %%TESTDIR%%;

        location ~ /echo\$ {
            return 200 "\$http_x_body";
        }
    }

$servers}

END

my $d = $t->testdir();

for my $n (0 .. $#cases) {
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

# per request: status, Content-Type, Content-Length, ETag and body
my $requests = 0;
$requests += @$_ - 2 for @cases;
$t->plan(5 * $requests + 1 + 2 + 4 + 4);

$t->run();

###############################################################################

my (%passed, $total);

for my $case (@cases) {
	my ($name, $port, @uris) = @$case;
	my $ok = 1;
	for my $uri (@uris) {
		my ($file) = $uri =~ m!([^/]+)$!;
		my $r = http_get($uri, PeerAddr => '127.0.0.1:' . port($port));
		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$name, $uri, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$name, $uri, Content-Type");
		$ok &= like($head, qr/\x0d\x0aContent-Length: \Q${\ length $files{$file}}\E\x0d\x0a/,
			"$name, $uri, Content-Length");
		$ok &= like($head, qr/\x0d\x0aETag: "[0-9a-f]+-[0-9a-f]+"\x0d\x0a/,
			"$name, $uri, ETag");
		$ok &= is($body, $files{$file}, "$name, $uri, body");
	}
	$passed{$name} = $ok;
}

# a third request for a cached file is answered from the cache

for my $name ('proxy_cache_path use_temp_path=off', 'proxy_cache_path use_temp_path=on') {
	my $uri = "/$index{$name}/small.html";
	$passed{$name} &= like(http_get($uri),
		qr/\x0d\x0aX-Cache: HIT\x0d\x0a(.*\x0d\x0a)?\x0d\x0asmall\z/s, "$name, $uri, HIT");
}

# POST bodies smaller and larger than client_body_buffer_size; nginx keeps the
# larger one in a file, and $request_body is then empty

{
	my $name = 'client_body_in_single_buffer';
	my $uri = "/$index{$name}/echo";
	for my $body ('x' x 100, 'y' x 3000) {
		my $size = length $body;
		my $r = http("POST $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
			. "Content-Length: $size\x0d\x0a\x0d\x0a$body");
		my ($head, $got) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		$passed{$name} &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/,
			"$name, $size bytes, status");
		$passed{$name} &= is($got, $size < 1024 ? $body : '', "$name, $size bytes, body");
	}
}

# the server is found by each of its names

{
	my $name = 'server_names_hash_*, connection_pool_size';
	my $uri = "/$index{$name}/small.html";
	for my $host (qw/ names.example www.names.example x.wild.names.example
		a-rather-long-server-name-for-the-hash.names.example /)
	{
		my $r = http("GET $uri HTTP/1.0\x0d\x0aHost: $host\x0d\x0a\x0d\x0a");
		$passed{$name} &= like($r,
			qr/^HTTP\/1\.1 200 OK\x0d\x0a.*\x0d\x0aX-Server: names\x0d\x0a(.*\x0d\x0a)?\x0d\x0asmall\z/s,
			"$name, $host");
	}
}

# buffer= and flush= change only when the lines are written: each request's
# line is in the log once the server has stopped

$t->stop();

my $log = $t->read_file('buffered.log');
my $name = $cases[0][0];
my $lines = grep { $log =~ /"GET \Q$_\E HTTP\/1\.0" 200 / } @{$cases[0]}[2 .. $#{$cases[0]}];
$passed{$name} &= is($lines, @{$cases[0]} - 2, "$name, lines logged");

$total = @cases;
diag("no-op: " . (grep { $_ } values %passed) . " of $total");

###############################################################################
