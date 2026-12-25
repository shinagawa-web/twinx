#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy scgi cache/)->plan(6)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/proxy  keys_zone=PROXY:1m;
    scgi_cache_path   %%TESTDIR%%/scgi   keys_zone=SCGI:1m;

    add_header X-C $upstream_cache_status always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /proxy {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache PROXY;
            proxy_cache_valid any 1m;
        }

        location /scgi {
            scgi_pass 127.0.0.1:8081;
            scgi_param DOCUMENT_URI $uri;
            scgi_cache SCGI;
            scgi_cache_key $uri;
            scgi_cache_valid any 1m;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my @kinds = qw/proxy scgi/;

leave("/$_/left") for @kinds;
select undef, undef, undef, 1.5;

for my $kind (@kinds) {
	like(http_get("/$kind/left"), qr!^HTTP/1.1 200 .*body of /$kind/left$!s,
		"$kind, first client left");
	like(http_get("/$kind/stayed"), qr!^HTTP/1.1 200 .*X-C: MISS!s,
		"$kind, client stayed");
	like(http_get("/$kind/stayed"),
		qr!^HTTP/1.1 200 .*X-C: HIT.*body of /$kind/stayed$!s,
		"$kind, client stayed, cached");
}

sub leave {
	my ($uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect to nginx: $!\n";
	$s->syswrite("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n");
	select undef, undef, undef, 0.2;
	$s->close();
}

sub http_daemon {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		if (fork()) {
			$client->close();
			next;
		}

		$client->sysread(my $request, 4096) or exit;
		$request =~ m!^GET (\S+)! or $request =~ m!DOCUMENT_URI\0([^\0]+)!
			or exit;
		my $body = "body of $1";
		select undef, undef, undef, 1;
		$client->syswrite("HTTP/1.1 200 OK\r\nConnection: close\r\n"
			. 'Content-Length: ' . length($body) . "\r\n\r\n$body");
		exit;
	}
}
