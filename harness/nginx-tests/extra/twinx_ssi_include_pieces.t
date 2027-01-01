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

my $t = Test::Nginx->new()->has(qw/http proxy ssi/);

$t->write_file_expand('nginx.conf', <<'CONF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_http_version 1.1;

        location / {
            ssi on;
            proxy_pass http://127.0.0.1:8081;
        }

        location /file/ {
            ssi on;
            alias %%TESTDIR%%/;
        }

        location /return/ {
            ssi on;
            default_type text/html;
            return 200 'a <!--#include virtual="$arg_a" --> b';
        }

        location /buffered/ {
            proxy_pass http://127.0.0.1:8081;
        }

        location /unbuffered/ {
            proxy_buffering off;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

CONF

my $long = join('', map { sprintf "%07d\n", $_ } 1 .. 50000);

$t->write_file('t.html', page('/unbuffered/file') . ' ' x 70000);
$t->write_file('small.html', page('/unbuffered/small'));
$t->run_daemon(\&http_daemon, port(8081), $t->testdir(), $long);
$t->plan(16)->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $uri ('/unbuffered/short', '/buffered/long') {
	my $start = $uri =~ /long/ ? $long : 'first';
	my ($during, $body) = get($t, "/page$uri", $uri);

	like($during, qr/^a \Q@{[substr($start, 0, 5)]}\E/, "$uri start before the rest");
	unlike($during, qr/last/, "$uri rest held");
	ok($body eq "a ${start}last b", "$uri body");
}

my ($during, $body) = get($t, '/file/t.html', '/unbuffered/file');

like($during, qr/^a first/, 'page from a file, start before the rest');
is($body =~ s/ +$//r, 'a firstlast b', 'page from a file, body');

($during, $body) = get($t, '/two/buffered/long1', '/buffered/long1');

like($during, qr/^a 0000001/, 'two includes, start before the rest');
ok($body eq "a ${long}last b ${long}last c", 'two includes, body');

($during, $body) = get($t, '/page/unbuffered/early', '/unbuffered/early');

like($during, qr/^a first/, 'closed early, start before the rest');
is($body, 'a firstlast b', 'closed early, body');

for my $page (['/file/small.html', '/unbuffered/small'],
	['/return/?a=/buffered/long3', '/buffered/long3'])
{
	my ($uri, $included) = @$page;
	my $start = $included =~ /long/ ? $long : 'first';
	($during, $body) = get($t, $uri, $included);

	like($during, qr/^a \Q@{[substr($start, 0, 5)]}\E/, "$uri start before the rest");
	ok($body eq "a ${start}last b", "$uri body");
}

sub page {
	my ($uri) = @_;

	return qq{a <!--#include virtual="$uri" --> b};
}

sub get {
	my ($t, $uri, $included) = @_;

	my $s = http("GET $uri HTTP/1.0" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', '');
	while ($sel->can_read(3)) {
		$s->sysread($buf, 65536, length $buf) or last;
		$during = (split /\x0d\x0a\x0d\x0a/, $buf, 2)[1] // '';
		last if length $during > 6;
	}

	$t->write_file('seen' . ($included =~ s!/!_!gr), '');

	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
	}

	return ($during, (split /\x0d\x0a\x0d\x0a/, $buf, 2)[1] // '');
}

sub http_daemon {
	my ($port, $dir, $long) = @_;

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

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		answer($client, $uri, $dir, $long) if $uri;
		close $client;
		exit 0;
	}
}

sub answer {
	my ($client, $uri, $dir, $long) = @_;

	my $page = $uri =~ m!^/page(/.*)! ? page($1)
		: $uri =~ m!^/two(/.*)1$! ? page("${1}1")
			. qq{ <!--#include virtual="${1}2" --> c}
		: undef;

	my $first = $page // ($uri =~ /long/ ? $long : 'first');
	my $last = defined $page ? '' : 'last';
	my $length = length($first . $last) + ($uri =~ m!^/un.*early! ? 10 : 0);

	print $client "HTTP/1.1 200 OK" . CRLF
		. "Content-Type: text/html" . CRLF
		. "Content-Length: $length" . CRLF
		. "Connection: close" . CRLF . CRLF
		. $first;

	return if defined $page;

	my $seen = "$dir/seen" . ($uri =~ s!/!_!gr);
	for (1 .. 100) {
		last if -e $seen || $uri =~ /2$/;
		select undef, undef, undef, 0.1;
	}

	print $client $last;
}
