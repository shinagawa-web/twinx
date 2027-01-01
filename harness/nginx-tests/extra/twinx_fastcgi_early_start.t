#!/usr/bin/perl

# An answer that starts before the application has read the request body goes
# to the client at once when it is larger than the buffers or not buffered.
# When the application never reads the body, nginx stops at
# fastcgi_send_timeout and cuts the answer; twinx passes it on whole, on
# purpose.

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
use Time::HiRes qw/ time /;

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my $size = 12_000_000;
my $large = 200_000;

# uri, body sent, status and length of the answer, whether it starts early

my @cases = (
	[ '/on/large/late', $size, "413 $large", 1 ],
	[ '/off/small/late', $size, '413 5', 1 ],
	[ '/keep/large/late', $size, "413 $large", 1 ],
	[ '/memory/large/late', $size, "413 $large", 1 ],
	[ '/on/small/late', $size, '413 5', 0 ],
	[ '/off/small/late', 10, '413 5', 1 ],
	[ '/on/large/never', $size, $twinx ? "413 $large" : '413 cut', 1 ],
	[ '/off/large/never', $size, $twinx ? "413 $large" : '413 cut', 1 ],
);

my $t = Test::Nginx->new()->has(qw/http fastcgi/)->plan(2 * @cases + 2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 0;
    fastcgi_send_timeout 2s;
    fastcgi_param REQUEST_URI $request_uri;
    fastcgi_param CONTENT_LENGTH $content_length;

    upstream kept {
        server 127.0.0.1:8081;
        keepalive 4;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /on/ {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /off/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_buffering off;
        }

        location /keep/ {
            fastcgi_pass kept;
            fastcgi_keep_conn on;
        }

        location /memory/ {
            client_body_buffer_size 16m;
            fastcgi_pass 127.0.0.1:8081;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081), $t->testdir());
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my @waiting = map { start($_) } @cases;
my $left = start([ '/off/large/late/left', $size ]);

for my $case (@cases) {
	my ($uri, $sent, $want, $early) = @$case;
	my $pipe = shift @waiting;
	my ($first, $got) = split / /, do { local $/; <$pipe> }, 2;

	is($got, $want, "$uri answer to $sent bytes");
	ok($early ? $first < 1 : $first >= 1, "$uri first byte to $sent bytes")
		or diag("first byte after $first s");
}

# nginx stops sending the body when it passes the answer on; twinx goes on

like($t->read_file('read.log'), $twinx ? qr!^/on/large/late $size$!m
	: qr!^/on/large/late (?\!$size$)\d+$!m, 'body the application got');

{ local $/; <$left> }

for (1 .. 60) {
	last if $t->read_file('read.log') =~ m!/left !;
	select undef, undef, undef, 0.1;
}

like($t->read_file('read.log'), qr!^/off/large/late/left (?\!$size$)\d+$!m,
	'no more of the body after the client left');

sub start {
	my ($case) = @_;

	pipe(my $out, my $in) or die "Can't create a pipe: $!\n";
	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		close $out;
		syswrite $in, ask(@$case);
		POSIX::_exit(0);
	}

	return $out;
}

sub ask {
	my ($uri, $length) = @_;

	local $SIG{PIPE} = 'IGNORE';

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or return '99 no connection';

	$s->blocking(0);

	my $rest = "POST $uri HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
		. "Content-Length: $length\r\n\r\n" . 'x' x $length;
	my ($got, $sent, $first) = ('');
	my $until = time() + 15;

	while (time() < $until) {
		my ($r, $w) = IO::Select->select(IO::Select->new($s),
			length $rest ? IO::Select->new($s) : undef, undef, 0.5);

		if ($r && @$r) {
			my $n = $s->sysread($got, 65536, length $got);
			last if defined $n ? $n == 0 : !$!{EAGAIN};
			$first = time() if $n && !defined $first;
			return 'left' if $n && $uri =~ /left/;
		}

		if ($w && @$w) {
			my $n = $s->syswrite($rest, 65536);
			if (defined $n) { substr($rest, 0, $n, '') }
			elsif (!$!{EAGAIN}) { $rest = '' }
			$sent = time() if $rest eq '';
		}
	}

	my ($head, $body) = split /\r\n\r\n/, $got, 2;
	return '99 no answer' unless defined $body && defined $sent;
	return '99 not ended' if time() >= $until;

	my ($status) = $head =~ m!^HTTP/1\.1 (\d+) !;
	my $whole = 1;

	if ($head =~ /Transfer-Encoding: chunked/i) {
		my ($raw, $at) = ($body, 0);
		($body, $whole) = ('', 0);

		while ($raw =~ /\G([0-9a-f]+)\r\n/gci) {
			my $n = hex $1;
			if ($n == 0) { $whole = 1; last }
			$at = pos $raw;
			last if $at + $n + 2 > length $raw;
			$body .= substr $raw, $at, $n;
			pos($raw) = $at + $n + 2;
		}
	}

	return sprintf '%.2f %s %s', $first - $sent, $status,
		$whole ? length $body : 'cut';
}

sub fastcgi_daemon {
	my ($port, $dir) = @_;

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
			answer($client, $dir);
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($client, $dir) = @_;
	my ($params, $body, $type, $length) = ('', 0);

	do {
		($type, $length, my $content) = record($client) or return;
		$params .= $content if $type == 4;
	} until $type == 4 && $length == 0;

	my ($uri, $size, $reads) = $params =~ m!(/\w+/(\w+)/(late|never)(?:/left)?)! or return;
	my $left = $size eq 'large' ? $large : 5;

	stdout($client, "Status: 413 Early\r\n\r\n");

	while ($left > 0) {
		my $n = $left < 8000 ? $left : 8000;
		stdout($client, 'y' x $n);
		$left -= $n;
	}

	# longer than fastcgi_send_timeout when the body is never read

	select undef, undef, undef, $reads eq 'never' ? 5 : 1.5;

	if ($reads eq 'late') {
		while (IO::Select->new($client)->can_read(1)) {
			($type, $length) = record($client) or last;
			last if $length == 0;
			$body += $length;
		}

		open my $log, '>>', "$dir/read.log" or return;
		syswrite $log, "$uri $body\n";
	}

	stdout($client, '');
	$client->syswrite(pack('CCnnCCx8', 1, 3, 1, 8, 0, 0));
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
