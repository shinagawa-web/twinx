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

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi cache/)->plan(24)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path    %%TESTDIR%%/proxy    keys_zone=proxy:1m;
    fastcgi_cache_path  %%TESTDIR%%/fastcgi  keys_zone=fastcgi:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location /proxy/ {
            proxy_pass              http://127.0.0.1:8081;
            proxy_cache             proxy;
            proxy_cache_key         $uri;
            proxy_cache_revalidate  on;
        }

        location /fastcgi/ {
            fastcgi_pass              127.0.0.1:8081;
            fastcgi_param             REQUEST_URI  $request_uri;
            fastcgi_cache             fastcgi;
            fastcgi_cache_key         $uri;
            fastcgi_cache_revalidate  on;
        }
    }
}

EOF

$t->run_daemon(\&backend, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $stale = '200 MISS, 200 REVALIDATED, 200 STALE';
my $error = '200 MISS, 200 REVALIDATED, 502 EXPIRED';

for my $by ('proxy', 'fastcgi') {
	is(states("/$by/told"), $stale, "$by - value of the 304");
	is(states("/$by/stored"), $stale, "$by - value of the stored answer");
	is(states("/$by/only"), $stale, "$by - value of a 304 without a time");
	is(states("/$by/gone"), $error, "$by - 304 with a time and no value");
	is(states("/$by/while_told"), $stale, "$by - while-revalidate of the 304");
	is(states("/$by/while_stored"), $stale,
		"$by - while-revalidate of the stored answer");
	is(states("/$by/while_only"), $stale,
		"$by - while-revalidate of a 304 without a time");
	is(states("/$by/replaced"), $error,
		"$by - if-error beside while-revalidate in the 304");
	is(state("/$by/while?up") . ', ' . state("/$by/while?down"),
		'200 MISS, 200 STALE', "$by - while-revalidate of the 200");
	is(state("/$by/zero?up") . ', ' . state("/$by/zero?down"),
		'200 MISS, 502 EXPIRED',
		"$by - if-error beside while-revalidate in the 200");
}

$t->stop();
$t->run();

for my $by ('proxy', 'fastcgi') {
	is(state("/$by/told?down"), '200 STALE', "$by - read again");
	is(state("/$by/gone?down"), '502 EXPIRED', "$by - read again, no value");
}

sub states {
	my ($uri) = @_;
	return join ', ', map { state("$uri?$_") } 'up', 'up', 'down';
}

sub state {
	my ($uri) = @_;
	my $r = http_get($uri) // '';
	my ($code) = $r =~ m!^HTTP/1\.\d (\d+)!;
	my ($cache) = $r =~ /^X-C: (\w+)/m;
	return ($code // 'none') . ' ' . ($cache // 'none');
}

sub fields {
	my ($kind, $renewal) = @_;
	my $ended = 'X-Accel-Expires: @' . (time() - 1) . "\r\n";
	my $value = "Cache-Control: stale-if-error=60\r\n";
	my $while = "Cache-Control: stale-while-revalidate=60\r\n";
	my $zero = "Cache-Control: stale-if-error=0, "
		. "stale-while-revalidate=60\r\n";
	my %fields = (
		while_told => ["X-Accel-Expires: \@1\r\n", $ended . $while],
		while_stored => [$ended . $while, ''],
		while_only => [$ended, $while],
		replaced => [$ended, $ended . $zero],
		while => [$ended . $while, ''],
		zero => [$ended . $zero, ''],
		told => ["X-Accel-Expires: \@1\r\n", $ended . $value],
		stored => [$ended . $value, ''],
		only => [$ended, $value],
		gone => [$ended . $value, $ended],
	);
	return $fields{$kind}[$renewal];
}

sub backend {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my ($request, $id) = received($client);
		my ($kind, $how) = $request =~ m!/(\w+)\?(up|down)!;
		next if !defined $kind || $how eq 'down';

		my $renewal = $request =~ /IF.NONE.MATCH/i ? 1 : 0;
		my $status = $renewal ? '304 Not Modified' : '200 OK';
		my $head = fields($kind, $renewal) . "ETag: \"x\"\r\n";
		my $rest = $renewal ? "\r\n" : "Content-Length: 2\r\n\r\nok";

		if (!defined $id) {
			print $client "HTTP/1.1 $status\r\nConnection: close\r\n"
				. $head . $rest;
			next;
		}

		my $out = "Status: $status\r\n" . $head . $rest;
		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);
	}
}

sub received {
	my ($client) = @_;
	my $request = readn($client, 8) // return '';

	if ($request !~ /^\x01/) {
		while ($request !~ /\r\n\r\n/) {
			$client->sysread($request, 4096, length $request) or last;
		}
		return $request;
	}

	my ($h, $params) = ($request, '');
	while (defined $h) {
		my (undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
		my $data = readn($client, $len + $pad) // last;
		$params .= substr($data, 0, $len) if $type == 4;
		return ($params, $id) if $type == 5 && $len == 0;
		$h = readn($client, 8);
	}
	return '';
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
