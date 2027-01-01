#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache ssi gunzip/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /unbuffered {
            ssi on;
            proxy_buffering off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /buffered {
            ssi on;
            proxy_pass http://127.0.0.1:8081;
        }

        location /cached {
            ssi on;
            proxy_cache one;
            proxy_cache_key page;
            proxy_cache_valid 200 1h;
            proxy_pass http://127.0.0.1:8081;
        }

        location /plain {
            ssi off;
            proxy_cache one;
            proxy_cache_key page;
            proxy_cache_valid 200 1h;
            proxy_pass http://127.0.0.1:8081/cached;
        }

        location /bad {
            gunzip on;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon, port(8081), $t->testdir());
$t->plan(8);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $uri ('/unbuffered', '/buffered') {
	my $s = http("GET $uri HTTP/1.0" . CRLF . CRLF, start => 1);
	my ($got, $closed) = ('', 0);

	while (IO::Select->new($s)->can_read(4)) {
		next if sysread($s, $got, 65536, length $got);
		$closed = 1;
		last;
	}

	ok($closed, "$uri client closed while the page goes on");
	unlike($got, qr/ b/, "$uri nothing after the failed include");

	for (1 .. 40) {
		last if -e $t->testdir() . "$uri.closed";
		select undef, undef, undef, 0.1;
	}

	ok(-e $t->testdir() . "$uri.closed", "$uri upstream closed");
}

http_get('/cached');
like(http_get('/plain'), qr/ b x+last$/, 'page cached whole');
like(http_get('/cached'), qr/^(?!.* b)/s, 'failed from cache');

###############################################################################

sub http_daemon {
	my ($port, $dir) = @_;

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
			$uri = $1 if m!^GET (/\w+)!;
			last if /^\x0d?\x0a?$/;
		}

		answer($client, $uri, $dir) if $uri;
		close $client;
		exit 0;
	}
}

sub answer {
	my ($client, $uri, $dir) = @_;

	print $client 'HTTP/1.1 200 OK' . CRLF
		. 'Content-Type: text/html' . CRLF
		. 'Connection: close' . CRLF;

	if ($uri eq '/bad') {
		print $client 'Content-Encoding: gzip' . CRLF . CRLF . 'not gzip';
		return;
	}

	print $client CRLF . 'a <!--#include virtual="/bad" --> b '
		. 'x' x ($uri eq '/unbuffered' ? 1 : 70000);

	if ($uri eq '/cached') {
		select undef, undef, undef, 0.5;
		print $client 'last';
		return;
	}

	if (IO::Select->new($client)->can_read(9)) {
		open my $f, '>', "$dir$uri.closed" or die;
		close $f;
	}
}

###############################################################################
