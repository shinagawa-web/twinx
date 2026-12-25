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

my @bad = (
	[space => "X A: v\r\n", 'X\x20...'],
	[start => " X: v\r\n", '\x20...'],
	[control => "X-B: w\r\nX\x01A: v\r\n", 'X\x01...'],
	[del => "X\x7fA: v\r\n", 'X\x7f...'],
	[nul => "X\0A: v\r\n", 'X\x00...'],
	[empty => ": v\r\n", '\x3a...'],
	[value => "X-A: v\0w\r\n", 'X-A: v\x00...'],
	[cr => "X-A: v\rw\r\n", 'X-A: v\x0d...'],
);
my @good = (
	[control_value => "X-A: v\x01w\r\n", "X-A: v\x01w\r\n"],
	[tab => "X-A: \tv\t \r\n", "X-A: \tv\t\r\n"],
	[high => "X\x80_!: v\r\n", "X\x80_!: v\r\n"],
	[lf => "X-A: v\nX-B: w\n", "X-A: v\r\nX-B: w\r\n"],
	[http => "HTTP/1.1 200 OK\r\nX-B: w\r\n", "X-B: w\r\n"],
);

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy cache ssi/);

$t->write_file_expand('nginx.conf', <<'EOC')->plan(5 * @bad + @good + 12);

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
        }
        location /off/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_buffering off;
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
        location /ssi.html {
            ssi on;
        }
    }
}

EOC

$t->write_file('ssi.html', '<!--#include virtual="/off/space" -->end');
$t->run_daemon(\&http_daemon, port(8081), { map { @$_[0, 1] } @bad, @good });
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for (@bad) {
	my ($name, undef, $log) = @$_;
	my $r = get("/$name");
	unlike($r, qr/\r\n0\r\n/, "$name");
	is(get("/off/$name"), '', "$name, unbuffered");
	is(get2("/$name"), 'HEADERS RST_STREAM 2', "$name, http2");
	is(get2("/off/$name"), 'HEADERS RST_STREAM 2',
		"$name, unbuffered http2");
	like($t->read_file('error.log'),
		qr/\[error\] .*upstream sent invalid trailer: "\Q$log\E" while reading/,
		"$name, log");
}

for (@good) {
	my ($name, undef, $sent) = @$_;
	like(get("/$name"), qr/\r\n0\r\n\Q$sent\E\r\n$/, "$name");
}

like(get('/not/space'), qr/\r\n0\r\n\r\n$/, 'not passed');
like(get("/cache/later/$_"), qr/X-Cache: MISS/, "$_, cache") for qw/space space tab/;
like(get('/cache/later/tab'), qr/X-Cache: HIT/, 'tab, cached');
like(get('/off/later/space'), qr/body(?!.*\r\n0\r\n)/s, 'unbuffered, later');
like(get('/later/space'), qr/body(?!.*\r\n0\r\n)/s, 'later');
like(get('/later/tab'), qr/body.*\r\n0\r\nX-A: /s, 'later, good');
like(get('/slow/space'), qr/body(?!.*\r\n0\r\n)/s, 'in pieces');
like(get('/slow/tab'), qr/body.*\r\n0\r\nX-A: /s, 'in pieces, good');
my $r = get('/ssi.html');
unlike($r, qr/X A/, 'subrequest');
unlike($r, qr/invalid/, 'subrequest, no text');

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
	my ($port, $trailers) = @_;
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
		my ($how, $name) = $head =~ m!^GET //?(?:(\w+)/)?(\w+) ! or next;
		$how //= '';
		my $end = "0\r\n$trailers->{$name}\r\n";
		my $r = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
			. "Connection: close\r\n\r\n4\r\nbody\r\n";
		if ($how =~ /later|slow/) {
			print $client $r;
			$r = '';
			select undef, undef, undef, 0.2;
		}
		for my $piece ($how eq 'slow' ? split(//, $end) : $r . $end) {
			print $client $piece;
			select undef, undef, undef, 0.01 if $how eq 'slow';
		}
		close $client;
	}
}
