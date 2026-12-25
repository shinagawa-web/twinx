#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_LINGER /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(32);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format r '$status|$request|$body_bytes_sent|$bytes_sent|$server_name';
    access_log %%TESTDIR%%/r.log r;
    error_log %%TESTDIR%%/info.log info;

    server {
        listen       127.0.0.1:8080;
        server_name  one;

        error_page 400 /page;

        location / {
            return 200 "ok";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  two;

        error_log %%TESTDIR%%/two.log info;

        location / {
            return 200 "ok";
        }
    }
}

EOF

$t->run();

my $closed = 'client prematurely closed connection';
my $reset = 'recv() failed (104: Connection reset by peer)';
my $line = 'while reading client request line';
my $piped = 'while reading client pipelined request line';
my $headers = 'while reading client request headers';
my $about = ', client: 127.0.0.1, server: ';
my $full = "GET / HTTP/1.1\r\nHost: one\r\n\r\n";


left($t, 'request line', '', 'GET /a HT', 0,
	qq{$closed $line${about}one, request: "GET /a HT"}, '400|GET /a HT|0|0|one');
left($t, 'request line, reset', '', 'GET /b HT', 1,
	qq{$reset $line${about}one, request: "GET /b HT"}, '400|GET /b HT|0|0|one');
left($t, 'header', '', "GET /c HTTP/1.1\r\nHost: o", 0,
	qq{$closed $headers${about}one, request: "GET /c HTTP/1.1"},
	'400|GET /c HTTP/1.1|0|0|one');
left($t, 'header, reset', '', "GET /d HTTP/1.1\r\nHost: o", 1,
	qq{$reset $headers${about}one, request: "GET /d HTTP/1.1"},
	'400|GET /d HTTP/1.1|0|0|one');
left($t, 'after host', '', "GET /e HTTP/1.1\r\nHost: two\r\nX: y", 0,
	qq{$closed $headers${about}two, request: "GET /e HTTP/1.1", host: "two"},
	'400|GET /e HTTP/1.1|0|0|two', 'two.log');
left($t, 'empty line', '', "\r\n", 0,
	qq{$closed $line${about}one}, '400||0|0|one');

left($t, 'second request line', $full, 'GET /f HT', 0,
	qq{$closed $line${about}one, request: "GET /f HT"}, '400|GET /f HT|0|0|one');
left($t, 'second header', $full, "GET /g HTTP/1.1\r\nHost: o", 0,
	qq{$closed $headers${about}one, request: "GET /g HTTP/1.1"},
	'400|GET /g HTTP/1.1|0|0|one');
left($t, 'second header, reset', $full, "GET /h HTTP/1.1\r\nHost: o", 1,
	qq{$reset $headers${about}one, request: "GET /h HTTP/1.1"},
	'400|GET /h HTTP/1.1|0|0|one');
left($t, 'pipelined request line', "${full}GET /i HT", '', 0,
	qq{$closed $piped${about}one, request: "GET /i HT"}, '400|GET /i HT|0|0|one');

my $addr = '127.0.0.1:' . port(8080);

left($t, 'no byte', '', '', 0,
	"client closed connection while waiting for request${about}$addr", '');
left($t, 'no byte, reset', '', '', 1,
	"$reset while waiting for request${about}$addr", '');
left($t, 'between requests', $full, '', 0,
	'client 127.0.0.1 closed keepalive connection', '');
left($t, 'between requests of the second server',
	"GET / HTTP/1.1\r\nHost: two\r\n\r\n", '', 0,
	'client 127.0.0.1 closed keepalive connection', '', 'two.log');
left($t, 'between requests, reset', $full, '', 1,
	'client 127.0.0.1 closed keepalive connection'
	. ' (104: Connection reset by peer)', '');

$t->stop();

is(scalar(lines($t, 'r.log')), 17, 'access lines in all');
is(scalar(grep { /closed|recv/ } lines($t, 'error.log')), 0,
	'nothing in the main log');

sub lines {
	my ($t, $name) = @_;
	return split /\n/, $t->read_file($name);
}

sub fresh {
	my ($t, $name, $before) = @_;
	my @lines = lines($t, $name);
	return join "\n", grep { !/^200\|/ } map { s/^.*?#\d+: \*\d+ //r }
		@lines[$before .. $#lines];
}

sub left {
	my ($t, $name, $first, $rest, $rst, $error, $access, $log) = @_;
	$log ||= 'info.log';
	my ($errors, $accesses) = map { scalar(lines($t, $_)) } $log, 'r.log';

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
	) or die "Can't connect to nginx: $!\n";
	$s->autoflush(1);

	if ($first ne '') {
		print $s $first;
		my $got = '';
		while ($got !~ /ok$/ && IO::Select->new($s)->can_read(5)) {
			$s->sysread($got, 4096, length $got) or last;
		}
	}
	print $s $rest if $rest ne '';
	select undef, undef, undef, 0.1;
	setsockopt($s, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0)) if $rst;
	close $s;

	for (1 .. 30) {
		select undef, undef, undef, 0.1;
		last if $_ > 2 && fresh($t, $log, $errors) eq $error
			&& fresh($t, 'r.log', $accesses) eq $access;
	}
	is(fresh($t, $log, $errors), $error, "$name: error log");
	is(fresh($t, 'r.log', $accesses), $access, "$name: access log");
}
