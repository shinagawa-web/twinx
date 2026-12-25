#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @limits = (['', 4096], ['/large', 8192], ['/small', 2048]);

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy cache/);

$t->write_file_expand('nginx.conf', <<'EOC')->plan(9 * @limits + 7);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;
    proxy_http_version 1.1;
    proxy_pass_trailers on;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082 http2;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            location /off/ {
                proxy_pass http://127.0.0.1:8081/;
                proxy_buffering off;
            }
        }
        location /large/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_buffer_size 8k;
            location /large/off/ {
                proxy_pass http://127.0.0.1:8081/;
                proxy_buffering off;
            }
        }
        location /small/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_buffer_size 2k;
            location /small/off/ {
                proxy_pass http://127.0.0.1:8081/;
                proxy_buffering off;
            }
        }
        location /not/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_pass_trailers off;
        }
        location /cache/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache one;
            proxy_cache_valid 1h;
            add_header X-Cache $upstream_cache_status;
        }
    }
}

EOC

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for (@limits) {
	my ($in, $limit) = @$_;
	my $over = $limit + 1;

	for my $how ('', '/off') {
		my $name = "$limit$how";
		like(get("$in$how/$limit"), qr/\r\n0\r\nX-A: a+\r\n\r\n$/,
			"$name, whole");
		unlike(get("$in$how/$over"), qr/\r\n0\r\n/, "$name, too big");
		is(logged($t, "$in$how/$over", $how && 'sending to client'), 1,
			"$name, log");
		like(get2("$in$how/$over"), qr/RST_STREAM 2$/, "$name, http2");
	}
	unlike(get("$in/70000"), qr/\r\n0\r\n/, "$limit, far too big");
}

like(get('/off/later/4097'), qr/body(?!.*\r\n0\r\n)/s, 'later');
is(logged($t, '/off/later/4097'), 1, 'later, log');
like(get('/off/later/4096'), qr/\r\n0\r\nX-A: a+\r\n\r\n$/, 'later, whole');
like(get('/not/70000'), qr/body\r\n0\r\n\r\n$/, 'not passed');
get('/cache/4097') for 1, 2;
is(logged($t, '/cache/4097'), 2, 'not kept in cache');
get('/cache/4096');
like(get('/cache/4096'), qr/X-Cache: HIT/, 'cache, whole');
is(logged($t, '/4096'), 0, 'whole, no log');

sub logged {
	my ($t, $uri, $while) = @_;
	$while ||= 'reading upstream';
	my @lines = $t->read_file('error.log') =~
		/\[error\] .*upstream sent too big trailers while $while, .*"GET \Q$uri\E HTTP/g;
	return scalar @lines;
}

sub get {
	my ($uri) = @_;
	return http("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "TE: trailers\r\nConnection: close, TE\r\n\r\n") // '';
}

sub get2 {
	my ($uri) = @_;
	my $s = Test::Nginx::HTTP2->new(port(8082));
	$s->new_stream({ headers => [
		{ name => ':method', value => 'GET' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost', mode => 1 },
		{ name => 'te', value => 'trailers', mode => 2 }] });
	my $frames = $s->read(all => [{ type => 'RST_STREAM' }],
		wait => 2);
	return join ' ', map { $_->{type}, $_->{code} // () } @$frames;
}

sub http_daemon {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $head = '';
		while (<$client>) { $head .= $_; last if /^\r?\n$/; }
		my ($later, $size) = $head =~ m!^GET /+(later/)?(\d+) ! or next;
		my $r = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
			. "Connection: close\r\n\r\n4\r\nbody\r\n";
		if ($later) {
			print $client $r;
			$r = '';
			select undef, undef, undef, 0.2;
		}
		$r .= "0\r\nX-A: " . 'a' x ($size - 9) . "\r\n\r\n";
		syswrite $client, $r;
		close $client;
	}
}
