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

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi memcached upstream_keepalive/);

my @modules = qw/proxy fastcgi scgi uwsgi memcached/;
my @modes = qw/good close part mute once empty/;

my @rows = (
	[ 'closed before the answer', 'GET', 'close', 'good', '', 200, '502, 200' ],
	[ 'closed inside the header', 'GET', 'part', 'good', '', 200, '502, 200' ],
	[ 'closed, POST', 'POST', 'close', 'good', '', 502, '502' ],
	[ 'closed, POST, non_idempotent', 'POST', 'close', 'good', 'error non_idempotent', 200, '502, 200' ],
	[ 'closed, off', 'GET', 'close', 'good', 'off', 502, '502' ],
	[ 'closed, timeout only', 'GET', 'close', 'good', 'timeout', 502, '502' ],
	[ 'closed, invalid answers only', 'GET', 'part', 'good', 'invalid_header', 502, '502' ],
	[ 'both closed', 'GET', 'close', 'part', '', 502, '502, 502' ],
	[ 'timeout, then closed', 'GET', 'mute', 'close', '', 502, '504, 502' ],
	[ 'closed, then timeout', 'GET', 'close', 'mute', '', 504, '502, 504' ],
);

my ($upstreams, $locations, @requests) = ('', '');

for my $m (0 .. $#modules) {
	my $module = $modules[$m];
	my $server = sub {
		my ($mode) = @_;
		my ($at) = grep { $modes[$_] eq $mode } 0 .. $#modes;
		return '127.0.0.1:' . port(8100 + 10 * $m + $at);
	};
	my @own = @rows;
	push @own, [ 'no header', 'GET', 'empty', 'good', '', 502, '502' ],
		[ 'no header, invalid_header', 'GET', 'empty', 'good', 'invalid_header', 200, '502, 200' ]
		if $module eq 'fastcgi';

	for my $n (0 .. $#own) {
		my ($name, $method, $first, $second, $next, @expect) = @{$own[$n]};
		next if $module eq 'memcached' && $method eq 'POST';
		$next =~ s/invalid_header/invalid_response/ if $module eq 'memcached';

		$upstreams .= "    upstream u_${module}_$n {\n        server " . $server->($first)
			. " max_fails=0;\n        server " . $server->($second) . " max_fails=0 backup;\n    }\n";
		$locations .= "        location /$module/$n. {\n            ${module}_pass "
			. ($module eq 'proxy' ? 'http://' : '') . "u_${module}_$n;\n"
			. ($next ? "            ${module}_next_upstream $next;\n" : '') . "        }\n";
		push @requests, [ "$module, $name", $method, "/$module/$n.", @expect,
			$first =~ /close|part/ && $module ];
	}

	next unless $module =~ /proxy|fastcgi|memcached/;
	$upstreams .= "    upstream k_$module {\n        server " . $server->('once')
		. " max_fails=0;\n        keepalive 1;\n    }\n";
	$locations .= "        location /$module/kept {\n            ${module}_pass "
		. ($module eq 'proxy' ? 'http://' : '') . "k_$module;\n        }\n";
}

my @kept = grep { /proxy|fastcgi|memcached/ } @modules;

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_read_timeout 1s;
    fastcgi_read_timeout 1s;
    scgi_read_timeout 1s;
    uwsgi_read_timeout 1s;
    memcached_read_timeout 1s;

    proxy_http_version 1.1;
    proxy_set_header Connection "";
    fastcgi_keep_conn on;
    fastcgi_param URI \$uri;
    scgi_param SCGI 1;
    uwsgi_param URI \$uri;

$upstreams
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set \$memcached_key \$uri;
        add_header X-Status \$upstream_status always;

$locations    }
}

END

for my $m (0 .. $#modules) {
	for my $n (0 .. $#modes) {
		next if $modes[$n] eq 'empty' && $modules[$m] ne 'fastcgi';
		$t->run_daemon(\&daemon, port(8100 + 10 * $m + $n), $modules[$m], $modes[$n]);
	}
}

$t->plan(@requests + grep({ $_->[5] } @requests) + @kept)->run();

for my $m (0 .. $#modules) {
	$t->waitforsocket('127.0.0.1:' . port(8100 + 10 * $m + $_)) for 0 .. 4;
}
$t->waitforsocket('127.0.0.1:' . port(8115));

my @sockets = map { http(request(@$_[1, 2]), start => 1) } @requests;
my @got = map { http('', socket => $_) } @sockets;

my @again = map {
	http(request('GET', "/$_/kept"));
	select undef, undef, undef, 0.1;
	http(request('GET', "/$_/kept"));
} @kept;

$t->stop();
my $log = $t->read_file('error.log');

for my $n (0 .. $#requests) {
	my ($name, $method, $uri, $status, $tries, $closed) = @{$requests[$n]};
	is(seen($got[$n]), "$status: $tries", $name);
	like($log, qr/\[error\] .*\d upstream prematurely closed connection while reading response header from upstream, .*"$method \Q$uri\E /,
		"$name, log") if $closed;
}

is(seen($again[$_]), '200: 502, 200', "$kept[$_], closed kept connection") for 0 .. $#kept;

sub request {
	my ($method, $uri) = @_;
	return "$method $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
		. ($method eq 'POST' ? "Content-Length: 4\x0d\x0a\x0d\x0abody" : "\x0d\x0a");
}

sub seen {
	my ($answer) = @_;
	my ($status) = $answer =~ /^HTTP\/1\.1 (\d+)/;
	my ($tries) = $answer =~ /X-Status: ([^\x0d]*)/;
	return ($status || '') . ': ' . ($tries || '');
}

sub daemon {
	my ($port, $module, $mode) = @_;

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
			answer($client, $module, $mode);
			exit 0;
		}

		close $client;
	}
}

sub receive {
	my ($c) = @_;
	my $got = '';
	sysread($c, $got, 65536) or return;
	while (IO::Select->new($c)->can_read(0.05)) {
		sysread($c, $got, 65536, length $got) or last;
	}
	return $got;
}

sub answer {
	my ($c, $module, $mode) = @_;
	my $got = receive($c) or return;

	return if $mode eq 'close';
	return IO::Select->new($c)->can_read(3) if $mode eq 'mute';

	my ($key) = $got =~ /^get (\S+)/;
	my $end = pack('CCnnCCNN', 1, 3, 1, 8, 0, 0, 0, 0);
	my $out = $module eq 'memcached' ? 'VALUE ' . ($key || '') . " 0 4\x0d\x0agood\x0d\x0aEND\x0d\x0a"
		: ($module eq 'proxy' ? 'HTTP/1.1 ' : 'Status: ') . "200 OK\x0d\x0aContent-Length: 4\x0d\x0a\x0d\x0agood";

	$out = substr($out, 0, 10) if $mode eq 'part';
	$out = $mode eq 'empty' ? $end : pack('CCnnCC', 1, 6, 1, length $out, 0, 0) . $out
		. ($mode eq 'part' ? '' : $end) if $module eq 'fastcgi';

	$c->syswrite($out);
	receive($c) if $mode eq 'once' || $module eq 'fastcgi' && $mode eq 'good';
}
