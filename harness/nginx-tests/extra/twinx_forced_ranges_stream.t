#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $body = join '', map { sprintf "%07d\n", $_ } 1 .. 16384;
my $half = length($body) / 2;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi upstream_keepalive/)
	->plan(25)->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081;
        keepalive 1;
    }

    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_buffer_size 4k;
    proxy_buffers 4 4k;
    fastcgi_buffer_size 4k;
    fastcgi_buffers 4 4k;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://u;
            proxy_force_ranges on;
        }

        location /unbuffered/ {
            proxy_pass http://u/;
            proxy_force_ranges on;
            proxy_buffering off;
        }

        location /fastcgi {
            fastcgi_pass 127.0.0.1:8082;
            fastcgi_force_ranges on;
        }
    }
}

END

$t->run_daemon(\&http_daemon, port(8081));
$t->run_daemon(\&fastcgi_daemon, port(8082));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));
$t->waitforsocket('127.0.0.1:' . port(8082));

for my $uri ('/slow', '/unbuffered/slow', '/fastcgi') {
	my ($r, $first, $took) = ranged($uri, 'bytes=8-40007', 40000);
	like($r, qr/^HTTP\/1\.1 206 .*^Content-Range: bytes 8-40007\/131072\x0d$/ms,
		"$uri head");
	is($first, substr($body, 8, 40000), "$uri range");
	cmp_ok($took, '<', 0.8, "$uri range before the rest");
}

my ($r, $got) = ranged('/slow', 'bytes=60000-70000', 10001);
like($r, qr/^Content-Length: 10001\x0d$/m, 'middle length');
is($got, substr($body, 60000, 10001), 'middle');

($r, $got) = ranged('/slow', 'bytes=-20000', 20000);
like($r, qr/^Content-Range: bytes 111072-131071\/131072\x0d$/m, 'suffix head');
is($got, substr($body, -20000), 'suffix');

like(get('/fast', 'Range: bytes=131072-'),
	qr/^HTTP\/1\.1 416 .*^Content-Range: bytes \*\/131072\x0d$/ms, '416');

$r = get('/fast', 'Range: bytes=0-9', 'If-Range: "e"');
like($r, qr/^HTTP\/1\.1 206 /, 'if-range');
is(http_content($r), substr($body, 0, 10), 'if-range content');

$r = get('/fast', 'Range: bytes=0-9', 'If-Range: "other"');
like($r, qr/^HTTP\/1\.1 200 /, 'if-range other');
is(http_content($r), $body, 'if-range other content');

$r = get('/chunked', 'Range: bytes=0-9');
like($r, qr/^HTTP\/1\.1 200 (?!.*^(Accept|Content)-Range)/ms, 'chunked');
is(http_content($r), $body, 'chunked content');

$r = get('/cut', 'Range: bytes=60000-70000');
like($r, qr/^HTTP\/1\.1 206 .*^Content-Length: 10001\x0d$/ms, 'cut head');
is(http_content($r), substr($body, 60000, $half - 60000), 'cut content');

$r = get('/cut', 'Range: bytes=8-17');
like($r, qr/^HTTP\/1\.1 206 /, 'cut after the range');
is(http_content($r), substr($body, 8, 10), 'cut after the range, content');

my $s = connected();
my $number = asked($s, '/number');
asked($s, '/fast', 'Range: bytes=10-19');
is(asked($s, '/number'), $number, 'connection used again');

sub get {
	my ($uri, @headers) = @_;
	return http(join(CRLF, "GET $uri HTTP/1.1", 'Host: localhost',
		'Connection: close', @headers) . CRLF . CRLF);
}

sub connected {
	return IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port(8080))
		|| die "Can't connect: $!\n";
}

sub ranged {
	my ($uri, $range, $length) = @_;
	my $s = connected();
	my $start = time();
	print $s "GET $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. "Range: $range" . CRLF . CRLF;
	my ($head, $content) = answer($s, $length);
	return ($head, $content, time() - $start);
}

sub asked {
	my ($s, $uri, @headers) = @_;
	print $s join(CRLF, "GET $uri HTTP/1.1", 'Host: localhost', @headers)
		. CRLF . CRLF;
	return (answer($s))[1];
}

sub answer {
	my ($s, $length) = @_;
	my ($got, $select, $end) = ('', IO::Select->new($s), time() + 5);

	while (1) {
		if ($got =~ /^(.*?\x0d\x0a)\x0d\x0a(.*)$/s) {
			my ($head, $content) = ($1, $2);
			$length = $1 if !defined $length
				&& $head =~ /^Content-Length: (\d+)/m;
			return ($head, $content)
				if defined $length && length($content) >= $length;
		}
		my $left = $end - time();
		last if $left <= 0 || !$select->can_read($left);
		last unless sysread($s, $got, 65536, length $got);
	}

	return ($got, '');
}

sub listening {
	my ($port) = @_;
	return IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		|| die "Can't create listening socket: $!\n";
}

sub http_daemon {
	my ($port) = @_;
	my $server = listening($port);
	my $number = 0;

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $c = $server->accept()) {
		$number++;
		next if fork();
		$c->autoflush(1);
		while (defined(my $line = <$c>)) {
			my ($uri) = $line =~ /^GET (\S+)/ or last;
			while (defined($line = <$c>)) { last if $line eq CRLF; }
			reply($c, $uri, $number);
		}
		exit 0;
	}
}

sub reply {
	my ($c, $uri, $number) = @_;

	if ($uri eq '/chunked') {
		print $c 'HTTP/1.1 200 OK' . CRLF
			. 'Transfer-Encoding: chunked' . CRLF . CRLF
			. sprintf('%x', length $body) . CRLF . $body . CRLF
			. '0' . CRLF . CRLF;
		return;
	}

	my $content = $uri eq '/number' ? $number : $body;
	my $first = $uri =~ /slow|cut/ ? $half : length $content;
	print $c 'HTTP/1.1 200 OK' . CRLF . 'ETag: "e"' . CRLF
		. 'Content-Length: ' . length($content) . CRLF . CRLF
		. substr($content, 0, $first);
	return if $first == length $content;
	exit 0 if $uri eq '/cut';
	select undef, undef, undef, 1;
	print $c substr($content, $first);
}

sub fastcgi_daemon {
	my ($port) = @_;
	my $server = listening($port);

	local $SIG{PIPE} = 'IGNORE';

	while (my $c = $server->accept()) {
		$c->autoflush(1);
		my $asked = 0;
		while ((read($c, my $head, 8) || 0) == 8) {
			my (undef, $type, undef, $length, $pad) = unpack 'CCnnC', $head;
			read $c, my $skipped, $length + $pad if $length + $pad;
			$asked = $type == 5 && $length == 0;
			last if $asked;
		}
		next unless $asked;
		print $c record(6, 'Content-Length: ' . length($body) . CRLF . CRLF),
			record(6, substr($body, 0, $half / 2)),
			record(6, substr($body, $half / 2, $half / 2));
		select undef, undef, undef, 1;
		print $c record(6, substr($body, $half, $half / 2)),
			record(6, substr($body, $half * 3 / 2)),
			record(6, ''), record(3, "\0" x 8);
		close $c;
	}
}

sub record {
	my ($type, $content) = @_;
	return pack('CCnnCC', 1, $type, 1, length($content), 0, 0) . $content;
}
