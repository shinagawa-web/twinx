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

my $t = Test::Nginx->new()->has(qw/http fastcgi/)->plan(8)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081 max_fails=1 fail_timeout=60s;
        server 127.0.0.1:8082 backup;
    }

    upstream late {
        server 127.0.0.1:8081 max_fails=1 fail_timeout=60s;
        server 127.0.0.1:8082 backup;
    }

    upstream non {
        server 127.0.0.1:8081 max_fails=1 fail_timeout=60s;
        server 127.0.0.1:8082 backup;
    }

    fastcgi_param REQUEST_URI $request_uri;
    fastcgi_next_upstream http_500 http_503 http_404;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            fastcgi_pass u;
        }

        location /late/ {
            fastcgi_pass late;
            fastcgi_next_upstream_timeout 500ms;
        }

        location /non/ {
            fastcgi_pass non;
            fastcgi_next_upstream http_500 non_idempotent;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081), 'app');
$t->run_daemon(\&fastcgi_daemon, port(8082), 'backup');
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

###############################################################################

is(twice('POST', '/500'), '500 app, 500 app', 'POST 500');
is(twice('LOCK', '/500'), '500 app, 500 app', 'LOCK 500');
is(twice('PATCH', '/500'), '500 app, 500 app', 'PATCH 500');
is(twice('POST', '/503'), '503 app, 503 app', 'POST 503');
is(twice('POST', '/404'), '404 app, 404 app', 'POST 404');
is(twice('GET', '/late/500'), '500 app, 500 app', 'GET after the timeout');

is(twice('GET', '/500'), '200 backup, 200 backup', 'GET 500');
is(twice('POST', '/non/500'), '200 backup, 200 backup', 'non_idempotent');

###############################################################################

sub twice {
	my ($method, $uri) = @_;
	return join ', ', map { ask($method, $uri) } 1 .. 2;
}

sub ask {
	my ($method, $uri) = @_;
	my $body = $method eq 'GET' ? '' : 'abc';
	my $got = http("$method $uri HTTP/1.0\r\nHost: localhost\r\n"
		. 'Content-Length: ' . length($body) . "\r\n\r\n$body") // '';
	my ($status) = $got =~ m!^HTTP/1\.1 (\d+)!;
	my ($app) = $got =~ /^X-App: (\w+)\r\n.*?\r\n\1$/ms;
	return ($status // 'none') . ' ' . ($app // 'none');
}

###############################################################################

sub record {
	my ($type, $content) = @_;
	return pack('CCnnCx', 1, $type, 1, length $content, 0) . $content;
}

sub fastcgi_daemon {
	my ($port, $name) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	) or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $params = '';

		while (($client->read(my $head, 8) // 0) == 8) {
			my (undef, $type, undef, $length, $padding)
				= unpack('CCnnC', $head);
			my $data = '';
			$client->read($data, $length + $padding)
				if $length + $padding;
			$params .= $data if $type == 4;
			last if $type == 5 && !$length;
		}

		my ($late, $status) = $params =~ m!/(late/)?(\d+)!;
		next unless $status;

		select undef, undef, undef, 0.8 if $late;
		$status = 200 if $name eq 'backup';

		print $client record(6, "Status: $status None\r\n"
			. "X-App: $name\r\n\r\n$name")
			. record(6, '') . record(3, pack('NCx3', 0, 0));
		close $client;
	}
}

###############################################################################
