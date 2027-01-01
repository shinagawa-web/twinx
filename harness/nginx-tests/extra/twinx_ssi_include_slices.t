#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache slice ssi/);

$t->write_file_expand('nginx.conf', <<'CONF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=NAME:1m;
    log_format cache "$uri $upstream_cache_status";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_http_version 1.1;

        location / {
            ssi on;
            proxy_pass http://127.0.0.1:8081;
        }

        location /plain/ {
            slice 100000;
            proxy_set_header Range $slice_range;
            proxy_pass http://127.0.0.1:8081;
        }

        location /cached/ {
            slice 100000;
            log_subrequest on;
            access_log %%TESTDIR%%/cache.log cache;
            proxy_cache NAME;
            proxy_cache_key $uri$slice_range;
            proxy_cache_valid 200 206 1h;
            proxy_set_header Range $slice_range;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

CONF

my %pages = (
	'/one' => 'a <!--#include virtual="/plain/one" --> b',
	'/two' => 'a <!--#include virtual="/plain/two" --> b '
		. '<!--#include virtual="/plain/other" --> c',
	'/cache' => 'a <!--#include virtual="/cached/one" --> b',
);

my $size = 100000;
my $long = join('', map { sprintf "%07d\n", $_ } 1 .. 31250);

$t->run_daemon(\&http_daemon, port(8081), $t->testdir(), $long, $size,
	\%pages);
$t->plan(9)->run()->waitforsocket('127.0.0.1:' . port(8081));

my ($during, $body) = get($t, '/one', '/plain/one');

like($during, qr/^a 0000001/, 'first slice before the second');
ok($body eq "a $long b", 'body');

($during, $body) = get($t, '/two', '/plain/two');

like($during, qr/^a 0000001/, 'two includes, first slice before the second');
ok($body eq "a $long b $long c", 'two includes, body');

($during, $body) = get($t, '/cache', '/cached/one');

like($during, qr/^a 0000001/, 'cache, first slice before the second');
ok($body eq "a $long b", 'cache, body');

($during, $body) = get($t, '/cache', '/cached/one');

ok($body eq "a $long b", 'from the cache, body');

$t->stop();

my ($first, @status) = map { (split)[1] } split /\n/, $t->read_file('cache.log');

is($first, 'MISS', 'cache, status');
is($status[-1], 'HIT', 'from the cache, status');

sub get {
	my ($t, $uri, $included) = @_;

	my $s = http("GET $uri HTTP/1.0" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', '');
	while ($sel->can_read(3)) {
		$s->sysread($buf, 65536, length $buf) or last;
		$during = (split /\x0d\x0a\x0d\x0a/, $buf, 2)[1] // '';
		last if length $during > 8;
	}

	$t->write_file('seen' . ($included =~ s!/!_!gr), '');

	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
	}

	return ($during, (split /\x0d\x0a\x0d\x0a/, $buf, 2)[1] // '');
}

sub http_daemon {
	my ($port, $dir, $long, $size, $pages) = @_;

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
		if (fork()) {
			close $client;
			next;
		}

		$client->autoflush(1);

		my ($uri, $from) = ('', undef);
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			$from = $1 if /^Range: bytes=(\d+)-/i;
			last if /^\x0d?\x0a?$/;
		}

		answer($client, $uri, $from, $dir, $long, $size, $pages) if $uri;
		close $client;
		exit 0;
	}
}

sub answer {
	my ($client, $uri, $from, $dir, $long, $size, $pages) = @_;

	if (my $page = $pages->{$uri}) {
		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "Content-Length: " . length($page) . CRLF
			. "Connection: close" . CRLF . CRLF
			. $page;
		return;
	}

	my $part = substr($long, $from // 0, $size);
	my $last = defined $from ? '' : substr($long, $size);

	wait_seen($dir, $uri) if $from;

	print $client "HTTP/1.1 " . (defined $from ? '206 Partial Content' : '200 OK')
		. CRLF
		. "Content-Type: text/html" . CRLF
		. "Content-Length: " . length($part . $last) . CRLF
		. (defined $from ? "Content-Range: bytes $from-"
			. ($from + length($part) - 1) . "/" . length($long) . CRLF : '')
		. "Connection: close" . CRLF . CRLF
		. $part;

	return if $last eq '';

	wait_seen($dir, $uri);
	print $client $last;
}

sub wait_seen {
	my ($dir, $uri) = @_;

	my $seen = "$dir/seen" . ($uri =~ s!/!_!gr);
	for (1 .. 100) {
		last if -e $seen || $uri =~ /other/;
		select undef, undef, undef, 0.1;
	}
}
