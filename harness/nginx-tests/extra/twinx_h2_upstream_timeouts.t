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
use Time::HiRes qw/ time /;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy grpc/);

my $step = 0.8;
my $large = 'x' x 65543;
my $done = qr/^HTTP\/1\.1 200 .*ok\x0d\x0a0\x0d\x0a\x0d\x0a$/s;
my $late = qr/^HTTP\/1\.1 504 .*X-Status: 504\x0d/s;

my @modes = qw/mute pinged head alive pieces good window half/;
my %port = map { $modes[$_] => 8081 + $_ } 0 .. $#modes;

my @rows = (
	[ 'no answer', 'mute', '', [], $late, 1.5, 6 ],
	[ 'no header, pings', 'pinged', '', [], $late, 1.5, 6 ],
	[ 'next server', 'next', '', [],
		qr/^HTTP\/1\.1 200 .*X-Status: 504, 200\x0d.*ok\x0d/s, 1.5, 6 ],
	[ 'no next server', 'next', 'next_upstream error', [], $late, 1.5, 6 ],
	[ 'header without data', 'head', '', [],
		qr/^HTTP\/1\.1 200 (?!.*\x0d\x0a0\x0d\x0a\x0d\x0a$)/s, 1.5, 6 ],
	[ 'pings after the header', 'alive', '', [], $done, 3, 8 ],
	[ 'slow data', 'pieces', '', [], $done, 3, 8 ],
	[ 'slow request body', 'good', '', [ qw/a b c d e/ ], $done, 3, 8 ],
	[ 'slow request body, no answer', 'mute', '', [ qw/a b c d/ ], $late, 3.9, 8 ],
	[ 'slow window', 'window', '', [ $large ], $done, 3, 8 ],
	[ 'slow window, send timeout', 'window', 'send_timeout 2s', [ $large ], $done, 3, 8 ],
	[ 'window updates which do not help', 'half', 'send_timeout 2s', [ $large ],
		$done, 3, 8 ],
	[ 'no window', 'mute', 'send_timeout 4s', [ $large ], $late, 3.5, 8 ],
);

my ($locations, @requests) = ('');

for my $module (qw/grpc proxy/) {
	my $scheme = $module eq 'grpc' ? 'grpc' : 'http';

	for my $n (0 .. $#rows) {
		my ($name, $mode, $set, $body, @expect) = @{$rows[$n]};
		my $to = $port{$mode} ? '127.0.0.1:' . port($port{$mode}) : $mode;

		$locations .= "        location /$module/$n {\n"
			. "            ${module}_pass $scheme://$to;\n"
			. ($set ? "            ${module}_$set;\n" : '')
			. "        }\n";
		push @requests, [ "$module, $name", "/$module/$n", $body, @expect ];
	}
}

$t->plan(2 * @requests)->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_body_buffer_size 1m;

    grpc_read_timeout 2s;

    proxy_read_timeout 2s;
    proxy_http_version 2;
    proxy_request_buffering off;

    upstream next {
        server 127.0.0.1:8081;
        server 127.0.0.1:8086 backup;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Status \$upstream_status always;

$locations    }
}

END

$t->run_daemon(\&http2_daemon, port($port{$_}), $_, $step) for @modes;
$t->run();
$t->waitforsocket('127.0.0.1:' . port($port{$_})) for @modes;

my @got = requests($step, map { [ @$_[1, 2] ] } @requests);

for my $n (0 .. $#requests) {
	my ($name, undef, undef, $expect, $least, $most) = @{$requests[$n]};
	my ($answer, $took) = @{$got[$n]};

	like($answer, $expect, $name);
	ok($took >= $least && $took < $most, "$name, time")
		or diag("took $took, expected $least to $most");
}

sub requests {
	my ($step, @wanted) = @_;
	my ($select, %all, @all) = (IO::Select->new());

	local $SIG{PIPE} = 'IGNORE';

	for (@wanted) {
		my ($uri, $body) = @$_;
		my $s = IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8080))
			or die "Can't connect to nginx: $!\n";

		$s->autoflush(1);
		print $s +(@$body ? 'POST ' : 'GET ') . $uri . " HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
			. "Connection: close\x0d\x0a"
			. (@$body ? 'Content-Length: ' . length(join '', @$body) . "\x0d\x0a" : '')
			. "\x0d\x0a";

		my @left = @$body;
		print $s shift @left if @left;

		my $one = { s => $s, left => \@left, start => time(), next => time() + $step,
			answer => '', took => 99 };
		push @all, $one;
		$all{$s} = $one;
		$select->add($s);
	}

	my $until = time() + 12;

	while ($select->count() && time() < $until) {
		for my $s ($select->can_read(0.05)) {
			my $one = $all{$s};
			next if sysread($s, $one->{answer}, 65536, length $one->{answer});
			$one->{took} = time() - $one->{start};
			$select->remove($s);
			close $s;
		}

		for my $one (grep { @{$_->{left}} && time() >= $_->{next} } @all) {
			next unless $select->exists($one->{s});
			my $s = $one->{s};
			print $s shift @{$one->{left}};
			$one->{next} += $step;
		}
	}

	return map { [ $_->{answer}, $_->{took} ] } @all;
}

sub http2_daemon {
	my ($port, $mode, $step) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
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
			answer($client, $mode, $step);
			exit 0;
		}

		close $client;
	}
}

sub answer {
	my ($c, $mode, $step) = @_;
	my $state = { buf => '', preface => 24 };
	my $ping = frame(6, 0, 0, 'x' x 8);

	return drain($c, $state, 10) if $mode eq 'mute';

	$c->syswrite(frame(4, 0, 0, ''));

	if ($mode eq 'pinged') {
		for (1 .. 10) {
			drain($c, $state, $step);
			$c->syswrite($ping);
		}
		return;
	}

	if ($mode eq 'window' || $mode eq 'half') {
		for (1 .. 4) {
			drain($c, $state, $step);
			$c->syswrite(frame(8, 0, 0, pack('N', 2)));
			$c->syswrite(frame(8, 0, 1, pack('N', 2))) if $mode eq 'window';
		}
		$c->syswrite(frame(8, 0, 1, pack('N', 8))) if $mode eq 'half';
	}

	drain($c, $state, 10, 1);
	$c->syswrite(frame(1, 4, 1, "\x88"));
	return drain($c, $state, 10) if $mode eq 'head';

	if ($mode eq 'alive' || $mode eq 'pieces') {
		for (1 .. 4) {
			drain($c, $state, $step);
			$c->syswrite($mode eq 'alive' ? $ping : frame(0, 0, 1, 'x'));
		}
	}

	$c->syswrite(frame(0, 1, 1, 'ok'));
	drain($c, $state, 2);
}

sub drain {
	my ($c, $state, $time, $whole) = @_;
	my $until = time() + $time;

	while (!$state->{closed} && !($whole && $state->{ended})) {
		my $left = $until - time();
		last if $left <= 0;
		next unless IO::Select->new($c)->can_read($left);

		sysread($c, $state->{buf}, 65536, length $state->{buf}) or $state->{closed} = 1;

		if ($state->{preface} && length $state->{buf} >= 24) {
			substr($state->{buf}, 0, 24, '');
			$state->{preface} = 0;
		}

		while (!$state->{preface} && length $state->{buf} >= 9) {
			my ($high, $low, $type, $flags) = unpack('CnCC', $state->{buf});
			my $len = ($high << 16) + $low;
			last if length $state->{buf} < 9 + $len;
			substr($state->{buf}, 0, 9 + $len, '');
			$state->{ended} = 1 if $type <= 1 && $flags & 1;
		}
	}
}

sub frame {
	my ($type, $flags, $stream, $payload) = @_;
	return pack('CnCCN', 0, length $payload, $type, $flags, $stream) . $payload;
}
