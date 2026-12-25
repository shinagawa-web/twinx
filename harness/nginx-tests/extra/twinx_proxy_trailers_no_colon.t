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

my @cases = (
	[middle => "X-A: v\r\nX-Line\r\nX-B: w\r\n",
		"X-A: v\r\nX-Line: \r\nX-B: w\r\n", 'x-a=v x-b=w x-line='],
	[only => "X-Line\r\n", "X-Line: \r\n", 'x-line='],
	[lf => "X-Line\nX-B: w\n", "X-Line: \r\nX-B: w\r\n", 'x-b=w x-line='],
	[http => "HTTP\r\nHTTP/1.1\r\n", "HTTP: \r\n", 'http='],
	[none => '', '', ''],
);

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/);

$t->write_file_expand('nginx.conf', <<'EOC')->plan(4 * @cases);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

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
    }
}

EOC

$t->run_daemon(\&http_daemon, port(8081), { map { @$_[0, 1] } @cases });
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for (@cases) {
	my ($name, undef, $sent, $sent2) = @$_;
	for my $uri ("/$name", "/off/$name") {
		like(get($uri), qr/\r\n0\r\n\Q$sent\E\r\n$/, "$uri");
		is(get2($uri), $sent2, "$uri, http2");
	}
}

sub get {
	my ($uri) = @_;
	return http("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "TE: trailers\r\nConnection: close, TE\r\n\r\n") // '';
}

sub get2 {
	my ($uri) = @_;
	my $s = Test::Nginx::HTTP2->new(port(8082));
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'GET' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost', mode => 1 },
		{ name => 'te', value => 'trailers', mode => 2 }] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my (undef, $last) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my $h = $last ? $last->{headers} : {};
	return join ' ', map { "$_=$h->{$_}" } sort keys %$h;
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
		my ($name) = $head =~ m!^GET /+(\w+) ! or next;
		print $client "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
			. "Connection: close\r\n\r\n4\r\nbody\r\n"
			. "0\r\n$trailers->{$name}\r\n";
		close $client;
	}
}
