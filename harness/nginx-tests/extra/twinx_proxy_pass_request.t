#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;
use Time::HiRes qw/ time /;

my $t = Test::Nginx->new()->has(qw/http proxy/)->plan(24);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_buffer_size 1k;
    proxy_buffers 4 1k;

    upstream u {
        server 127.0.0.1:8082 max_fails=0;
        server 127.0.0.1:8081 backup;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
        location /off {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
        }
        location /off/length {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
        }
        location /off/other {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
            proxy_set_header Content-Length 7;
        }
        location /off/unbuffered {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
            proxy_request_buffering off;
        }
        location /off/get {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
            proxy_method GET;
        }
        location /off/set {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
            proxy_set_body "own";
        }
        location /off/headers {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_request_body off;
            proxy_pass_request_headers off;
        }
        location /off/next {
            proxy_pass http://u;
            proxy_pass_request_body off;
            proxy_next_upstream http_503 non_idempotent;
        }

        location /rate {
            proxy_pass http://127.0.0.1:8081;
            proxy_limit_rate $arg_rate;
        }
        location /rate/off {
            proxy_pass http://127.0.0.1:8081;
            proxy_limit_rate $arg_rate;
            proxy_buffering off;
        }
        location /rate/ignore {
            proxy_pass http://127.0.0.1:8081;
            proxy_limit_rate $arg_rate;
            proxy_ignore_headers X-Accel-Buffering;
        }
        location /rate/ignore/off {
            proxy_pass http://127.0.0.1:8081;
            proxy_limit_rate $arg_rate;
            proxy_buffering off;
            proxy_ignore_headers X-Accel-Buffering;
        }
        location /small {
            proxy_pass http://127.0.0.1:8081;
            proxy_limit_rate 1000;
        }
        location /small/timeout {
            proxy_pass http://127.0.0.1:8081;
            proxy_limit_rate 1000;
            proxy_read_timeout 1s;
        }
    }
}

END

$t->run_daemon(\&http_daemon, port(8081));
$t->run_daemon(\&http_daemon, port(8082));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));
$t->waitforsocket('127.0.0.1:' . port(8082));

is(answer(post('/')), 'POST length=5 body=hello', 'on');
is(answer(chunked('/')), 'POST length=5 body=hello', 'on, chunked');

my @off = (
	[post('/off'), 'POST length=5 body=', 'off'],
	[post('/off/length'), 'POST length= body=', 'off, no length'],
	[post('/off/other'), 'POST length=7 body=', 'off, other length'],
	[post('/off/unbuffered'), 'POST length=5 body=', 'off, not buffered'],
	[post('/off/get'), 'GET length=5 body=', 'off, other method'],
	[post('/off/set'), 'POST length=3 body=own', 'off, proxy_set_body'],
	[post('/off/headers'), 'POST length=5 body=', 'off, no header fields'],
	[post('/off', ''), 'POST length=0 body=', 'off, length 0'],
	[post('/off/next'), 'POST length=5 body=', 'off, next server'],
	[chunked('/off'), 'POST length=5 body=', 'off, chunked'],
);

is(answer($_->[0]), $_->[1], $_->[2]) for @off;

is(limited('/rate?rate=4000&b=', 8000), 'limited', 'buffering');
is(complete('/rate/off?rate=500&b=', 8000), 'complete', 'no buffering');
is(complete('/rate?rate=500&b=no', 8000), 'complete', 'X-Accel-Buffering no');
is(limited('/rate/off?rate=4000&b=yes', 8000), 'limited', 'X-Accel-Buffering yes');
is(limited('/rate/ignore?rate=4000&b=no', 8000), 'limited',
	'X-Accel-Buffering no, ignored');
is(limited('/rate/ignore?rate=4000&b=NO', 8000), 'limited',
	'X-Accel-Buffering NO, ignored');
is(complete('/rate/ignore/off?rate=500&b=yes', 8000), 'complete',
	'X-Accel-Buffering yes, ignored');
is(complete('/rate/ignore/off?rate=500&b=', 8000), 'complete', 'no buffering, ignored');

is(limited('/small?k=length', 3000), 'limited', 'small answer');
is(limited('/small?k=chunked', 3000), 'limited', 'small answer, chunked');
is(limited('/small?k=close', 3000), 'limited', 'small answer, no length');
is(limited('/small/timeout?k=length', 3000), 'limited', 'small answer, read timeout');

sub post {
	my ($uri, $body) = @_;
	$body = 'hello' unless defined $body;
	return http("POST $uri HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
		. 'Content-Length: ' . length($body) . "\r\n\r\n$body", start => 1);
}

sub chunked {
	my ($uri) = @_;
	return http("POST $uri HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
		. "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", start => 1);
}

sub answer {
	my ($s) = @_;
	my $r = http_end($s);
	return defined $r && $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : undef;
}

sub complete {
	my ($uri, $size) = @_;
	my $r = http("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n");
	return defined $r && ($r =~ tr/X//) >= $size ? 'complete' : 'incomplete';
}

sub limited {
	my ($uri, $size) = @_;
	my $r = http("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n");
	my $end = time();

	return 'incomplete' unless defined $r && ($r =~ tr/X//) >= $size;
	return 'no time' unless $r =~ /^Answered: ([\d.]+)/m;
	return $end - $1 > 0.7 ? 'limited' : 'not limited';
}

sub http_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		next if fork();

		$client->autoflush(1);

		my ($method, $uri, $length, $r) = ('', '', '', '');

		my $wait = 8;

		while (IO::Select->new($client)->can_read($wait)) {
			$client->sysread(my $buf, 4096) or last;
			$r .= $buf;
			next unless $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
			my $got = length $1;

			($method, $uri) = ($1, $2) if $r =~ /^(\S+) (\S+)/;
			$length = $1 if $r =~ /^Content-Length: (\d+)/mi;
			last if $uri =~ m!^/(rate|small)! || $got && $length && $got >= $length;
			last if $port == port(8082);
			$wait = 1 if $uri =~ m!^/off! && $uri ne '/off/set';
		}

		my $body = $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : '';
		my $head = "HTTP/1.1 200 OK\r\nConnection: close\r\n"
			. sprintf("Answered: %.3f\r\n", time());

		if ($port == port(8082)) {
			print $client "HTTP/1.1 503 Unavailable\r\nConnection: close\r\n"
				. "Content-Length: 0\r\n\r\n";

		} elsif ($uri =~ m!^/rate!) {
			$head .= "X-Accel-Buffering: $1\r\n" if $uri =~ /b=(\w+)/;
			print $client "${head}Content-Length: 8000\r\n\r\n" . 'X' x 8000;

		} elsif ($uri =~ /k=chunked/) {
			print $client "${head}Transfer-Encoding: chunked\r\n\r\nbb8\r\n"
				. 'X' x 3000 . "\r\n0\r\n\r\n";

		} elsif ($uri =~ /k=close/) {
			print $client "$head\r\n" . 'X' x 3000;

		} elsif ($uri =~ /k=length/) {
			print $client "${head}Content-Length: 3000\r\n\r\n" . 'X' x 3000;

		} else {
			$body = "$method length=$length body=$body";
			print $client $head . 'Content-Length: ' . length($body) . "\r\n\r\n$body";
		}

		close $client;
		exit;
	}
}
