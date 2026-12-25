#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(9);

$t->todo_alerts();

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
    worker_connections 10;
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  listed;

        error_log    %%TESTDIR%%/listed.log alert;

        large_client_header_buffers 4 1k;

        location / {
            return 200 listed;
        }
    }

    server {
        listen       127.0.0.1:8080 default_server;
        server_name  marked;

        error_log    %%TESTDIR%%/marked.log alert;

        http2 on;
        client_header_timeout 1s;
        client_header_buffer_size 8k;
        large_client_header_buffers 4 1k;

        location / {
            return 200 marked;
        }
    }
}

EOC

$t->run();

my $s = start("GET / HTTP/1.1\r\nHost: listed\r\nConnection: close\r\n\r\n");
like(rest($s, 5), qr/ 200 .*listed$/s, 'the named server answers');

$s = start("GET / HTTP/1.1\r\nHost: other\r\nConnection: close\r\n\r\n");
like(rest($s, 5), qr/ 200 .*marked$/s, 'the marked server answers');

$s = start("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" . pack('NCN', 0x4, 0, 0));
is(unpack('x3 C', part($s)), 4, 'http2 of the marked server');
close $s;

$s = start("GET / HTTP/1.1\r\nHost: listed\r\nConnection: close\r\n"
	. 'X-Long: ' . ('x' x 2000) . "\r\n\r\n");
like(rest($s, 5), qr/ 200 .*listed$/s,
	'client_header_buffer_size of the marked server');

my $begun = time();
$s = start("GET / HTTP/1.1\r\nHost: listed\r\n");
ok(defined rest($s, 5), 'client_header_timeout of the marked server');
cmp_ok(time() - $begun, '>', 0.5, 'not closed at once');

my @held;
for (1 .. 15) {
	push @held, start("GET / HTTP/1.1\r\n");
	select undef, undef, undef, 0.05;
}

is(refused($t, 'listed.log'), 0, 'refused, not in the log of the listed server');
cmp_ok(refused($t, 'marked.log'), '>', 0,
	'refused, in the log of the marked server');
is(refused($t, 'error.log'), 0, 'refused, not in the main log');

sub start {
	my ($text) = @_;
	local $SIG{PIPE} = 'IGNORE';
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
	) or return;
	$s->syswrite($text);
	return $s;
}

sub part {
	my ($s) = @_;
	my $got = '';
	IO::Select->new($s)->can_read(5) and $s->sysread($got, 16384);
	return $got . "\0" x 4;
}

sub rest {
	my ($s, $limit) = @_;
	my ($got, $until) = ('', time() + $limit);
	while ((my $left = $until - time()) > 0) {
		IO::Select->new($s)->can_read($left) or last;
		$s->sysread($got, 16384, length $got) or return $got;
	}
	return;
}

sub refused {
	my ($t, $name) = @_;
	return scalar grep { /\[alert\] .* worker_connections are not enough$/ }
		split /\n/, $t->read_file($name);
}
