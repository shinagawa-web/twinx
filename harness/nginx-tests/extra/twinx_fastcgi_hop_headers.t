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

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(19)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    fastcgi_param REQUEST_METHOD $request_method;
    fastcgi_param REQUEST_URI $uri;

    add_header X-Cache $upstream_cache_status always;
    add_header X-Came "$upstream_http_transfer_encoding|$upstream_http_connection|$upstream_http_keep_alive" always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /cache/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_key $uri;
            fastcgi_cache_valid 200 1m;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $r = get('/connection');
unlike($r, qr/^Connection: x-hop/mi, 'connection');
like($r, qr/^X-Came: \|x-hop\|\x0d$/m, 'connection variable');

$r = get('/keep');
unlike($r, qr/^Keep-Alive:/mi, 'keep-alive');
like($r, qr/^X-Came: \|\|timeout=7\x0d$/m, 'keep-alive variable');

$r = get('/te');
like($r, qr/^X-Came: chunked\|\|\x0d$/m, 'transfer-encoding variable');
is(framed($r), "body\n", 'transfer-encoding body');

$r = http_get('/te');
is(fields($r, 'Transfer-Encoding'), '', 'transfer-encoding HTTP/1.0');
like($r, qr/\x0d\x0a\x0d\x0abody\n$/, 'transfer-encoding HTTP/1.0 body');

like(get('/both'), qr/^HTTP\/1.1 502 /, 'transfer-encoding and length');
like(get('/cache/both'), qr/^HTTP\/1.1 502 .*^X-Cache: MISS\x0d$/ms,
	'cache transfer-encoding and length');
like(get('/cache/both'), qr/^HTTP\/1.1 502 .*^X-Cache: MISS\x0d$/ms,
	'cache transfer-encoding and length not stored');

for my $state ('MISS', 'HIT') {
	$r = http_get('/cache/all');
	like($r, qr/^X-Cache: $state\x0d$/m, "cache $state");
	unlike($r, qr/^(Transfer-Encoding|Keep-Alive):|^Connection: x-hop/mi,
		"cache $state headers");
	like($r, qr/^X-Came: chunked\|x-hop\|timeout=7\x0d$/m,
		"cache $state variables");
}

$t->stop();

my @lines = $t->read_file('error.log') =~ /\[error\] .*(upstream sent .*?), client/g;
is(scalar @lines, 3, 'logged');
is($lines[0], 'upstream sent "Content-Length" and "Transfer-Encoding" headers'
	. ' at the same time while reading response header from upstream',
	'log line');

sub get {
	my ($uri) = @_;
	return http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOF
}

sub fields {
	my ($r, $name) = @_;
	my ($head) = split /\x0d\x0a\x0d\x0a/, $r;
	return join ',', $head =~ /^$name: (.*?)\x0d?$/mgi;
}

sub framed {
	my ($r) = @_;
	my (undef, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
	my $te = fields($r, 'Transfer-Encoding');
	my $length = fields($r, 'Content-Length');
	return $body if $te eq '' && $length eq length $body;
	return $1 if $te eq 'chunked' && $length eq ''
		&& $body =~ /^5\x0d\x0a(.{5})\x0d\x0a0\x0d\x0a\x0d\x0a$/s;
	return 'not framed';
}

sub fastcgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my %te = ('Transfer-Encoding' => 'chunked');
	my %connection = ('Connection' => 'x-hop');
	my %keep = ('Keep-Alive' => 'timeout=7');
	my %answers = (
		'/connection' => {%connection},
		'/keep' => {%keep},
		'/te' => {%te},
		'/both' => {%te, 'Content-Length' => 5},
		'/cache/both' => {%te, 'Content-Length' => 5},
		'/cache/all' => {%te, %connection, %keep},
	);

	while (my $client = $server->accept()) {
		my ($id, $params) = (1, '');

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			my $rec = readn($client, $len + $pad);
			last unless defined $rec;
			$params .= substr($rec, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}

		my ($uri) = $params =~ /REQUEST_URI([\/a-z]+)/;
		my $h = $answers{$uri // ''} || {};

		my $out = "Content-Type: text/plain\r\n"
			. join('', map { "$_: $h->{$_}\r\n" } sort keys %$h)
			. "\r\nbody\n";

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

		close $client;
	}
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
