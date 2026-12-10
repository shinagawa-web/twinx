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
use Time::HiRes qw/ time sleep /;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi memcached cache/);

my $step = 0.8;
my $ok = qr/^HTTP\/1\.1 200 .*ok(\x0d\x0a0\x0d\x0a\x0d\x0a)?$/s;
my $late = qr/^HTTP\/1\.1 504 .*X-Status: 504\x0d/s;
my $next = qr/^HTTP\/1\.1 200 .*X-Status: 504, 200\x0d.*ok/s;
my $head = 'reading response header from upstream';

my @protocols = qw/proxy fastcgi scgi uwsgi memcached/;
my %port = map { $protocols[$_] => 8081 + $_ } 0 .. $#protocols;

my @plain = (
	[ 'no answer', 'mute', [], $late, 1.5, 6, $head ],
	[ 'header in slow pieces', 'head', [], $late, 1.5, 6, $head ],
	[ 'slow body', 'body', [], $ok, 3, 8 ],
);

my @upload = (
	[ 'slow upload', 'good', [ qw/a b c d LAST/ ], $ok, 3, 8 ],
	[ 'slow upload, no answer', 'mute', [ qw/a b c LAST/ ], $late, 3.9, 8, $head ],
	[ 'answer during the upload', 'early', [ qw/a LAST/ ], $ok, 0, 8 ],
);

my @rows = map { my $p = $_; map { [ $p, '', @$_ ] } @plain, $p eq 'memcached' ? () : @upload }
	@protocols;

push @rows, (
	[ 'proxy', 'next', 'next server', 'mute', [], $next, 1.5, 6, $head ],
	[ 'fastcgi', 'next', 'next server', 'mute', [], $next, 1.5, 6, $head ],
	[ 'fastcgi', 'cache', 'slow body, cached', 'body', [], $ok, 3, 8 ],
	[ 'proxy', 'upgrade', 'upgraded, silent client', 'push', [],
		qr/^HTTP\/1\.1 101 .*ppppok$/s, 3, 8 ],
	[ 'proxy', 'upgrade', 'upgraded, silent server', 'listen', [ qw/a b c d LAST/ ],
		qr/^HTTP\/1\.1 101 .*ok$/s, 3, 8 ],
	[ 'proxy', 'upgrade', 'upgraded, both silent', 'idle', [], qr/^HTTP\/1\.1 101 /, 1.5, 6 ],
);

my ($locations, @requests) = ('');

for my $n (0 .. $#rows) {
	my ($protocol, $kind, $name, $mode, $body, @expect) = @{$rows[$n]};
	my $to = $kind eq 'next' ? "next_$protocol" : '127.0.0.1:' . port($port{$protocol});
	$to = "http://$to" if $protocol eq 'proxy';

	$locations .= "        location /$n/ {\n            ${protocol}_pass $to;\n"
		. ($kind eq 'cache' ? "            fastcgi_cache one;\n" : '')
		. ($kind eq 'upgrade' ? "            proxy_set_header Upgrade \$http_upgrade;\n"
			. "            proxy_set_header Connection upgrade;\n" : '')
		. "        }\n";
	push @requests, [ "$protocol, $name", "/$n/$mode.", $body, $kind, @expect ];
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_read_timeout 2s;
    fastcgi_read_timeout 2s;
    scgi_read_timeout 2s;
    uwsgi_read_timeout 2s;
    memcached_read_timeout 2s;

    proxy_http_version 1.1;
    proxy_request_buffering off;
    fastcgi_request_buffering off;
    scgi_request_buffering off;
    uwsgi_request_buffering off;

    fastcgi_param URI \$uri;
    scgi_param SCGI 1;
    scgi_param URI \$uri;
    uwsgi_param URI \$uri;

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;
    fastcgi_cache_key \$uri;
    fastcgi_cache_valid 1m;

    upstream next_proxy {
        server 127.0.0.1:8081;
        server 127.0.0.1:8086 backup;
    }

    upstream next_fastcgi {
        server 127.0.0.1:8082;
        server 127.0.0.1:8087 backup;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set \$memcached_key \$uri;

        add_header X-Status \$upstream_status always;

$locations    }
}

END

my @daemons = ((map { [ port($port{$_}), $_, '' ] } @protocols),
	[ port(8086), 'proxy', 'once' ], [ port(8087), 'fastcgi', 'once' ]);

$t->run_daemon(\&daemon, @$_, $step) for @daemons;
$t->plan(2 * @requests + grep { $_->[7] } @requests)->run();
$t->waitforsocket('127.0.0.1:' . $_->[0]) for @daemons;

my @got = requests($step, map { [ @$_[1 .. 3] ] } @requests);

$t->stop();
my $log = $t->read_file('error.log');

for my $n (0 .. $#requests) {
	my ($name, $uri, undef, undef, $expect, $least, $most, $action) = @{$requests[$n]};
	my ($answer, $took) = @{$got[$n]};

	like($answer, $expect, $name);
	ok($took >= $least && $took < $most, "$name, time")
		or diag("took $took, expected $least to $most");
	next unless $action;
	like($log, qr/\[error\] .*upstream timed out \(\d+: [^)]+\) while $action, .*"(GET|POST) \Q$uri\E /,
		"$name, log");
}

sub requests {
	my ($step, @wanted) = @_;
	my ($select, %all, @all) = (IO::Select->new());

	local $SIG{PIPE} = 'IGNORE';

	for (@wanted) {
		my ($uri, $body, $kind) = @$_;
		my $s = IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8080))
			or die "Can't connect to nginx: $!\n";
		my $upload = @$body && $kind ne 'upgrade';

		$s->autoflush(1);
		print $s +($upload ? 'POST ' : 'GET ') . $uri . " HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
			. ($kind eq 'upgrade' ? "Upgrade: foo\x0d\x0aConnection: upgrade\x0d\x0a"
				: "Connection: close\x0d\x0a")
			. ($upload ? 'Content-Length: ' . length(join '', @$body) . "\x0d\x0a" : '')
			. "\x0d\x0a";

		my @left = @$body;
		print $s shift @left if $upload;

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

sub daemon {
	my ($port, $protocol, $always, $step) = @_;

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
			answer($client, $protocol, $always, $step);
			exit 0;
		}

		close $client;
	}
}

sub answer {
	my ($c, $protocol, $always, $step) = @_;
	my $got = '';

	return unless drain($c, \$got, qr!/\d+/\w+\.!, 10);
	my ($uri, $mode) = $got =~ m!(/\d+/(\w+)\.)!;
	$mode = $always || $mode;

	if ($mode =~ /^(push|listen|idle)$/) {
		$c->syswrite("HTTP/1.1 101 Switching\x0d\x0aUpgrade: foo\x0d\x0a"
			. "Connection: upgrade\x0d\x0a\x0d\x0a");
		if ($mode eq 'push') {
			for (1 .. 4) {
				sleep($step);
				$c->syswrite('p');
			}
		}
		return drain($c, \$got, undef, 10) if $mode eq 'idle';
		return if $mode eq 'listen' && !drain($c, \$got, qr/LAST/, 10);
		$c->syswrite('ok');
		return;
	}

	return drain($c, \$got, undef, 10) if $mode eq 'mute';
	return if $mode eq 'good' && !drain($c, \$got, qr/LAST/, 10);

	my @head = $protocol eq 'memcached' ? ('VAL', 'UE ', $uri, ' 0 6', "\x0d\x0a")
		: (($protocol eq 'proxy' ? 'HTTP/1.1 ' : 'Status: ') . "200 OK\x0d\x0a",
			"X-A: a\x0d\x0a", "X-B: b\x0d\x0a", "Content-Length: 6\x0d\x0a", "\x0d\x0a");
	my @body = ('x', 'x', 'x', 'x', 'ok');
	my $end = $protocol eq 'memcached' ? "\x0d\x0aEND\x0d\x0a" : '';

	my @pieces = $mode eq 'head' ? (@head, join('', @body) . $end)
		: $mode eq 'body' ? (join('', @head), @body[0 .. 3], $body[4] . $end)
		: (join('', @head, @body) . $end);

	for my $n (0 .. $#pieces) {
		sleep($step) if $n;
		my $piece = $pieces[$n];
		if ($protocol eq 'fastcgi') {
			$piece = pack('CCnnCC', 1, 6, 1, length $piece, 0, 0) . $piece;
			$piece .= pack('CCnnCCNN', 1, 3, 1, 8, 0, 0, 0, 0) if $n == $#pieces;
		}
		$c->syswrite($piece) or return;
	}

	drain($c, \$got, qr/LAST/, 1.2) if $mode eq 'early';
	drain($c, \$got, undef, 0.3);
}

sub drain {
	my ($c, $got, $wanted, $time) = @_;
	my $until = time() + $time;

	while (!defined $wanted || $$got !~ $wanted) {
		my $left = $until - time();
		return 0 if $left <= 0 || !IO::Select->new($c)->can_read($left);
		sysread($c, $$got, 65536, length $$got) or return 0;
	}

	return 1;
}
