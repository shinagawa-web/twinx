#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX ();
use Time::HiRes qw/ time sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi cache/)->plan(12);

configure($t, '');

$t->run_daemon(\&daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

updated($t, 'wait', 2, 'worker_shutdown_timeout 1s;');
updated($t, 'drop', 3, 'worker_shutdown_timeout 1s;');

sub updated {
	my ($t, $name, $want, $next) = @_;
	my @uris = ("/p/$name", "/f/$name");

	like(http_get($_), qr/ MISS\x0d.*^1$/ms, "$_ cached") for @uris;
	sleep 2.1;

	my @clients = map { http_get($_, start => 1) } @uris;
	like(begun($clients[$_]), qr/ STALE\x0d.*^1$/ms, "$uris[$_] update")
		for 0, 1;
	sleep 0.3;

	configure($t, $next);
	kill 'HUP', $t->read_file('nginx.pid') =~ /(\d+)/;

	is(newer($_), $want, "$_ after a reload") for @uris;
}

sub begun {
	my ($s) = @_;
	my $got = '';
	while (IO::Select->new($s)->can_read(3)) {
		$s->sysread($got, 4096, length $got) or last;
		last if $got =~ /\x0d\x0a\x0d\x0a\d/;
	}
	return $got;
}

sub newer {
	my ($uri) = @_;
	my $body = 'none';
	my $end = time() + 8;
	while (time() < $end) {
		($body) = (http_get($uri) || '') =~ /\x0d\x0a\x0d\x0a(\d+)/;
		$body = 'none' unless defined $body;
		last if $body =~ /^\d+$/ && $body > 1;
		sleep 0.1;
	}
	return $body;
}

sub configure {
	my ($t, $main) = @_;

	$t->write_file_expand('nginx.conf', <<"END" . <<'END');

$main

END
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path    %%TESTDIR%%/p  keys_zone=P:1m;
    fastcgi_cache_path  %%TESTDIR%%/f  keys_zone=F:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Status $upstream_cache_status;

        location /p/ {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache P;
            proxy_cache_valid 200 1s;
            proxy_cache_use_stale updating;
            proxy_cache_background_update on;
        }

        location /f/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_cache F;
            fastcgi_cache_key $uri;
            fastcgi_cache_valid 200 1s;
            fastcgi_cache_use_stale updating;
            fastcgi_cache_background_update on;
        }
    }
}

END
}

sub record {
	my ($type, $content) = @_;
	return pack('CCnnCx', 1, $type, 1, length $content, 0) . $content;
}

sub daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	my %count;

	while (my $client = $server->accept()) {
		my $got = '';
		while ($got !~ /\x0d\x0a\x0d\x0a|\x01\x05\x00\x01\x00\x00..$/s) {
			$client->sysread($got, 4096, length $got) or last;
		}

		my ($uri) = $got =~ m!(/[pf]/(?:wait|drop))! or next;
		my $n = ++$count{$uri};

		next if fork();

		sleep($uri =~ /drop/ ? 3 : 2) if $n == 2;

		my $head = "Content-Type: text/plain\x0d\x0a";
		$client->syswrite($got =~ /^\x01/
			? record(6, "$head\x0d\x0a$n\n") . record(6, '')
				. record(3, "\0" x 8)
			: "HTTP/1.0 200 OK\x0d\x0a${head}Content-Length: "
				. length("$n\n") . "\x0d\x0a\x0d\x0a$n\n");
		$client->close();
		POSIX::_exit(0);
	}
}
