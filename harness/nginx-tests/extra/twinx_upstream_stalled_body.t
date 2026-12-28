#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ sleep time /;

my $t = Test::Nginx->new()->has(qw/http fastcgi memcached cache/);

my $whole = qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0axxxxok$/s;
my $short = qr/^HTTP\/1\.1 200 (?!.*ok$)/s;
my $open = qr/^HTTP\/1\.1 200 (?=.*^Transfer-Encoding: chunked\x0d\x0a)(?!.*^0\x0d\x0a\x0d\x0a\z)/ms;

my @rows = (
	[ 'stderr during the body', '/f/stderr', $whole, 0 ],
	[ 'stderr during the body, unbuffered', '/u/stderr', $whole, 0 ],
	[ 'record in slow pieces', '/f/pieces', $whole, 0 ],
	[ 'record in slow pieces, unbuffered', '/u/pieces', $whole, 0 ],
	[ 'stalled body', '/f/stall', $short, 1 ],
	[ 'stalled body, cached', '/c/stall', $short, 1 ],
	[ 'stalled body without a length, cached', '/c/stallopen', $open, 1 ],
	[ 'stalled value', '/m/stall', $short, 1 ],
);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;
    fastcgi_cache_key $uri;
    fastcgi_cache_valid 1m;
    fastcgi_param URI $uri$is_args$args;
    fastcgi_read_timeout 2s;
    memcached_read_timeout 2s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set $memcached_key $uri;

        location /f/ { fastcgi_pass 127.0.0.1:8081; }
        location /u/ { fastcgi_pass 127.0.0.1:8081; fastcgi_buffering off; }
        location /c/ { fastcgi_pass 127.0.0.1:8081; fastcgi_cache one; add_header X-Cache $upstream_cache_status; }
        location /m/ { memcached_pass 127.0.0.1:8082; }
    }
}

EOC

$t->run_daemon(\&daemon, port(8081), 'fastcgi');
$t->run_daemon(\&daemon, port(8082), 'memcached');
$t->plan(2 * @rows + 2)->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

my @sockets = map { http("GET $_->[1] HTTP/1.1\x0d\x0aHost: localhost\x0d\x0aConnection: close\x0d\x0a\x0d\x0a",
	start => 1) } @rows;
my @got = map { http('', socket => $_) } @sockets;
my @again = map { http_get("$_?whole") } qw(/c/stall /c/stallopen);

$t->stop();
my $log = $t->read_file('error.log');

for my $n (0 .. $#rows) {
	my ($name, $uri, $expect, $late) = @{$rows[$n]};
	my ($line) = grep { /upstream timed out.*"GET \Q$uri\E / } split /\n/, $log;

	like($got[$n], $expect, $name);
	if ($late) {
		like($line, qr/\[error\] .*upstream timed out \(110: [^)]+\) while reading upstream, /, "$name, log");
	} else {
		is($line, undef, "$name, log");
	}
}

like($again[0], qr/^X-Cache: MISS\x0d\x0a.*ok$/ms, 'stalled body, second request');
like($again[1], qr/^X-Cache: MISS\x0d\x0a.*ok$/ms, 'stalled body without a length, second request');

sub daemon {
	my ($port, $kind) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			answer($client, $kind);
			exit 0;
		}

		close $client;
	}
}

sub record {
	my ($type, $data, $length) = @_;
	return pack('CCnnCC', 1, $type, 1, $length || length $data, 0, 0) . $data;
}

sub answer {
	my ($c, $kind) = @_;

	sysread($c, my $got, 65536) or return;
	my ($uri) = $got =~ m!(/\w/\w+(?:\?whole)?)! or return;

	if ($kind eq 'memcached') {
		$c->syswrite("VALUE $uri 0 6\x0d\x0axx");
		IO::Select->new($c)->can_read(6);
		return;
	}

	my $head = ($uri =~ /open/ ? '' : "Content-Length: 6\x0d\x0a") . "X-A: a\x0d\x0a\x0d\x0a";
	if ($uri =~ /whole/) {
		$c->syswrite(record(6, $head . 'xxxxok') . record(3, "\0" x 8));
		return;
	}

	$c->syswrite(record(6, $head . 'xx'));

	if ($uri =~ /stall/) {
		IO::Select->new($c)->can_read(6);
		return;
	}

	my $end = record(3, "\0" x 8);
	my @pieces = $uri =~ /stderr/ ? ((map { record(7, "note $_") } 1 .. 3), record(6, 'xxok') . $end)
		: (record(6, 'x', 4), 'x', 'o', 'k' . $end);

	for (@pieces) {
		sleep(0.6);
		$c->syswrite($_);
	}
}
