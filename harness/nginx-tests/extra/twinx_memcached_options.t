#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content http_end /;
use Socket qw/ CRLF SOL_SOCKET SO_RCVBUF inet_aton /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http memcached rewrite/);

my ($ok, $slow, $none1, $none2, $full, $stop, $invalid, $missing) =
	map { '127.0.0.1:' . port($_) } 8081 .. 8088;

my $long = 'a' x 1500;
my $huge = 'set $k aaaaaaaa; ' . 'set $k $k$k$k$k$k$k$k$k$k$k; ' x 6
	. 'set $memcached_key $k;';

my @rows = (
	[ 'defaults', '', $ok, 'k', 200, qr/peer=127\.0\.0\.1 ka=0/ ],
	[ 'memcached_bind', 'memcached_bind 127.0.0.2;', $ok, 'k', 200,
		qr/peer=127\.0\.0\.2 / ],
	[ 'memcached_socket_keepalive', 'memcached_socket_keepalive on;',
		$ok, 'k', 200, qr/ ka=1/ ],
	[ 'memcached_buffer_size', 'memcached_buffer_size 1k;', $ok, 'k', 200,
		qr/peer=/ ],
	[ 'memcached_buffer_size', 'memcached_buffer_size 1k;', $ok, $long, 502 ],
	[ 'defaults', '', $ok, $long, 200, qr/peer=/ ],
	[ 'memcached_read_timeout', 'memcached_read_timeout 1s;', $slow, 'k',
		504 ],
	[ 'defaults', '', $slow, 'k', 200, qr/peer=/ ],
	[ 'memcached_connect_timeout', 'memcached_connect_timeout 1s;', $full,
		'k', 504 ],
	[ 'memcached_send_timeout',
		'memcached_send_timeout 1s; memcached_read_timeout 30s;',
		$stop, 'huge', 504 ],
	[ 'memcached_send_timeout',
		'memcached_send_timeout 30s; memcached_read_timeout 1s;',
		$stop, 'huge', 502 ],
	[ 'memcached_next_upstream_tries', 'memcached_next_upstream_tries 2;',
		"$none1 $none2 $ok", 'k', 502 ],
	[ 'defaults', '', "$none1 $none2 $ok", 'k', 200, qr/peer=/ ],
	[ 'memcached_next_upstream_tries', 'memcached_next_upstream_tries 3;',
		"$none1 $none2 $ok", 'k', 200, qr/peer=/ ],
	[ 'memcached_next_upstream_timeout',
		'memcached_read_timeout 1s; memcached_next_upstream_timeout 500ms;',
		"$slow $ok", 'k', 504 ],
	[ 'memcached_read_timeout', 'memcached_read_timeout 1s;', "$slow $ok",
		'k', 200, qr/peer=/ ],
	[ 'defaults', '', "$invalid $ok", 'k', 502 ],
	[ 'memcached_next_upstream', 'memcached_next_upstream not_found;',
		"$invalid $ok", 'k', 502 ],
	[ 'memcached_next_upstream',
		'memcached_next_upstream invalid_response;',
		"$invalid $ok", 'k', 200, qr/peer=/ ],
	[ 'defaults', '', "$missing $ok", 'k', 404 ],
	[ 'memcached_next_upstream',
		'memcached_next_upstream invalid_response;',
		"$missing $ok", 'k', 404 ],
	[ 'memcached_next_upstream', 'memcached_next_upstream not_found;',
		"$missing $ok", 'k', 200, qr/peer=/ ],
);

my ($upstreams, $locations) = ('', '');
for my $n (0 .. $#rows) {
	my ($name, $conf, $pass, $path) = @{$rows[$n]};
	if ($pass =~ / /) {
		$upstreams .= "    upstream u$n {\n"
			. join('', map { "        server $_;\n" } split / /, $pass)
			. "    }\n";
		$pass = "u$n";
	}
	my $key = $path eq 'huge' ? $huge : 'set $memcached_key $uri;';
	$locations .= "        location /$n/ { $key"
		. " memcached_pass $pass; $conf }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$upstreams
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

END

$t->run_daemon(\&memcached_fake_daemon, port(8081), 0);
$t->run_daemon(\&memcached_fake_daemon, port(8082), 2);
$t->run_daemon(\&full_queue_daemon, port(8085), $t->testdir());
$t->run_daemon(\&stopped_daemon, port(8086));
$t->run_daemon(\&memcached_fake_daemon, port(8087), 0, 'ERROR');
$t->run_daemon(\&memcached_fake_daemon, port(8088), 0, 'END');

$t->plan(scalar @rows)->run();

$t->waitforsocket($ok);
$t->waitforsocket($slow);
$t->waitforsocket($stop);
$t->waitforsocket($invalid);
$t->waitforsocket($missing);
for (1 .. 50) {
	last if -e $t->testdir() . '/full';
	select undef, undef, undef, 0.1;
}

my @socket = map { http_get("/$_/$rows[$_][3]", start => 1) } 0 .. $#rows;

for my $n (0 .. $#rows) {
	my ($name, $conf, $pass, $path, $status, $value) = @{$rows[$n]};
	my $what = "$name, $conf "
		. (length $path > 20 ? 'a long key' : "key $path") . " from $pass";
	my $r = http_end($socket[$n]) || '';
	my ($code) = $r =~ /^HTTP\/1\.1 (\d+) /;
	$code = 0 unless defined $code;

	if ($status != 200) {
		is($code, $status, "$what, status $code");
		next;
	}

	my $body = http_content($r);
	$body = '' unless defined $body;
	ok($code == 200 && $body =~ $value, "$what, $code $body");
}

sub keepalive_timer {
	my ($peer, $local) = @_;
	my $hex = sub {
		my ($host, $port) = @_;
		sprintf('%08X:%04X', unpack('V', inet_aton($host)), $port);
	};
	my ($from, $to) = ($hex->(@$peer), $hex->(@$local));
	open my $fh, '<', '/proc/net/tcp' or return 0;
	while (<$fh>) {
		my @f = split;
		next unless @f > 5 && $f[1] eq $from && $f[2] eq $to;
		my ($tr) = split /:/, $f[5];
		return $tr eq '02' ? 1 : 0;
	}
	return 0;
}

sub memcached_fake_daemon {
	my ($port, $delay, $reply) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		if (fork() != 0) {
			close $client;
			next;
		}

		$client->autoflush(1);

		my $l = <$client>;
		if (defined $l && $l =~ /^get (\S+)\x0d\x0a/) {
			my $key = $1;
			select undef, undef, undef, $delay || 0.3;

			my $ka = keepalive_timer(
				[ $client->peerhost(), $client->peerport() ],
				[ $client->sockhost(), $client->sockport() ]);
			my $v = 'peer=' . $client->peerhost() . " ka=$ka";

			print $client defined $reply ? $reply . CRLF
				: "VALUE $key 0 " . length($v) . CRLF
				. $v . CRLF . 'END' . CRLF;
		}

		close $client;
		exit 0;
	}
}

sub stopped_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	setsockopt($server, SOL_SOCKET, SO_RCVBUF, 4096);

	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		if (fork() != 0) {
			close $client;
			next;
		}

		sysread($client, my $buf, 1024) or exit 0;
		select undef, undef, undef, 2;
		exit 0;
	}
}

sub full_queue_daemon {
	my ($port, $dir) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 1,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my @fill = map {
		IO::Socket::INET->new(
			Proto => 'tcp',
			PeerAddr => "127.0.0.1:$port",
			Blocking => 0
		)
	} 1 .. 4;

	select undef, undef, undef, 0.5;

	open my $fh, '>', "$dir/full" or die "Can't create $dir/full: $!\n";
	close $fh;

	sleep 1000 while 1;
}
