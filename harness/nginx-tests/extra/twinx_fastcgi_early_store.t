#!/usr/bin/perl

# An answer that starts before the application has read the request body and is
# also cached or stored: it is read to its end when the client leaves, and one
# cut before its END_REQUEST record is not kept.

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;
use POSIX ();
use Socket qw/ SHUT_WR /;

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my $size = 12_000_000;
my $large = 400_000;
my $half = $large / 2;

# uri, the answer to the client, what is kept of it; the answer to a client
# that leaves is not looked at

my @cases = (
	[ '/cache/whole/large', $large, "HIT $large" ],
	[ '/cache/whole/left', undef, "HIT $large" ],
	[ '/cache/reset/large', 'cut', "MISS $large" ],
	[ '/cache/reset/small', 'cut', "MISS $large" ],
	[ '/cache/reset/left', undef, "MISS $large" ],
	[ '/cache/close/large', $half, $twinx ? "MISS $large" : "HIT $half" ],
	[ '/cache/close/small', 1000, $twinx ? "MISS $large" : 'HIT 1000' ],
	[ '/cache/close/left', undef, $twinx ? "MISS $large" : "HIT $half" ],
	[ '/store/whole/large', $large, $large ],
	[ '/store/whole/left', undef, $large ],
	[ '/store/reset/large', 'cut', 'none' ],
	[ '/store/reset/small', 'cut', 'none' ],
	[ '/store/reset/left', undef, 'none' ],
	[ '/store/close/large', $half, $twinx ? 'none' : $half ],
	[ '/store/close/small', 1000, $twinx ? 'none' : 1000 ],
	[ '/store/close/left', undef, $twinx ? 'none' : $half ],
);

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(@cases + grep { defined $_->[1] } @cases);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 0;
    fastcgi_param REQUEST_URI $request_uri;
    fastcgi_param CONTENT_LENGTH $content_length;
    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /cache/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_key $uri;
            fastcgi_cache_methods POST;
            fastcgi_cache_valid any 1h;
            add_header X-Cache $upstream_cache_status always;
        }

        location /store/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_store %%TESTDIR%%/stored$uri;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081), $t->testdir());
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my @waiting = map { start($_) } @cases;
my @got = map { local $/; my $pipe = $_; scalar <$pipe> } @waiting;

select undef, undef, undef, 3;

for my $case (@cases) {
	my ($uri, $want, $kept) = @$case;
	my $got = shift @got;

	is($got, "- $want", "$uri answer") if $uri =~ /store/ && defined $want;
	is($got, "MISS $want", "$uri answer") if $uri =~ /cache/ && defined $want;

	my $file = $t->testdir() . "/stored$uri";
	is($uri =~ /cache/ ? ask($uri, 1) : -e $file ? -s $file : 'none', $kept,
		"$uri kept");
}

sub start {
	my ($case) = @_;

	pipe(my $out, my $in) or die "Can't create a pipe: $!\n";
	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		close $out;
		syswrite $in, ask($case->[0], $size, !defined $case->[1]);
		POSIX::_exit(0);
	}

	return $out;
}

sub ask {
	my ($uri, $length, $leaves) = @_;

	local $SIG{PIPE} = 'IGNORE';

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or return 'no connection';

	$s->blocking(0);

	my $method = $uri =~ /store/ ? 'GET' : 'POST';
	my $rest = "$method $uri HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
		. "Content-Length: $length\r\n\r\n" . 'x' x $length;
	my $got = '';
	my $until = time() + 10;

	while (time() < $until) {
		my ($r, $w) = IO::Select->select(IO::Select->new($s),
			length $rest ? IO::Select->new($s) : undef, undef, 0.5);

		if ($r && @$r) {
			my $n = $s->sysread($got, 65536, length $got);
			last if defined $n ? $n == 0 : !$!{EAGAIN};
			return 'left' if $n && $leaves;
		}

		if ($w && @$w) {
			my $n = $s->syswrite($rest, 65536);
			if (defined $n) { substr($rest, 0, $n, '') }
			elsif (!$!{EAGAIN}) { $rest = '' }
		}
	}

	my ($head, $body) = split /\r\n\r\n/, $got, 2;
	my ($cache) = ($head // '') =~ /^X-Cache: (\w+)/m;
	return 'no answer' unless defined $body;
	return ($cache // '-') . ' ' . length $body if $head =~ /^Content-Length/mi;
	my $total = 0;

	while ($body =~ s/^([0-9a-f]+)\r\n//i) {
		my $n = hex $1;
		return ($cache // '-') . " $total" if $n == 0;
		last if $n + 2 > length $body;
		substr($body, 0, $n + 2, '');
		$total += $n;
	}

	return ($cache // '-') . ' cut';
}

sub fastcgi_daemon {
	my ($port) = @_;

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
			answer($client);
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($client) = @_;
	my ($params, $type, $length) = ('');

	do {
		($type, $length, my $content) = record($client) or return;
		$params .= $content if $type == 4;
	} until $type == 4 && $length == 0;

	my ($end, $part) = $params =~ m!/\w+/(whole|reset|close)/(\w+)! or return;
	$end = 'whole' if $params !~ /CONTENT_LENGTH$size/;

	my $first = $end ne 'whole' && $part eq 'small' ? 1000 : $half;

	stdout($client, "Status: 200 OK\r\n\r\n");
	stdout($client, 'y' x 1000) for 1 .. $first / 1000;
	select undef, undef, undef, 1 if $params =~ /CONTENT_LENGTH$size/;

	# a close with the body unread resets the connection

	return if $end eq 'reset';

	if ($end eq 'close') {
		$client->shutdown(SHUT_WR);
		select undef, undef, undef, 1;
		return;
	}

	stdout($client, 'y' x 1000) for 1 .. ($large - $first) / 1000;
	stdout($client, '');
	$client->syswrite(pack('CCnnCCx8', 1, 3, 1, 8, 0, 0));

	while (IO::Select->new($client)->can_read(1)) {
		($type, $length) = record($client) or last;
		last if $length == 0;
	}
}

sub record {
	my ($client) = @_;

	my $head = exactly($client, 8) // return;
	my (undef, $type, undef, $length, $pad) = unpack 'CCnnC', $head;
	my $content = exactly($client, $length + $pad) // return;

	return ($type, $length, substr $content, 0, $length);
}

sub exactly {
	my ($client, $n) = @_;
	my $got = '';

	while (length $got < $n) {
		return unless IO::Select->new($client)->can_read(3);
		$client->sysread($got, $n - length $got, length $got) or return;
	}

	return $got;
}

sub stdout {
	my ($client, $text) = @_;
	my $out = pack('CCnnCC', 1, 6, 1, length $text, 0, 0) . $text;

	while (length $out) {
		my $n = $client->syswrite($out) or return;
		substr($out, 0, $n, '');
	}
}
