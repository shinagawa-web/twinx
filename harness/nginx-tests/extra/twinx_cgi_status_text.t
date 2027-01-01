#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use POSIX ();

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http fastcgi scgi uwsgi cache upstream_keepalive/)->plan(36)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path  %%TESTDIR%%/fastcgi  keys_zone=fastcgi:1m;
    scgi_cache_path     %%TESTDIR%%/scgi     keys_zone=scgi:1m;

    fastcgi_param  ASKED  "<$uri>";
    scgi_param     ASKED  "<$uri>";
    uwsgi_param    ASKED  "<$uri>";

    upstream kept {
        server 127.0.0.1:8081;
        keepalive 1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /fastcgi/ {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /kept/ {
            fastcgi_pass kept;
            fastcgi_keep_conn on;
        }

        location /scgi/ {
            scgi_pass 127.0.0.1:8082;
        }

        location /uwsgi/ {
            uwsgi_pass 127.0.0.1:8082;
        }

        location /fastcgi_cache/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache fastcgi;
            fastcgi_cache_key $uri;
            fastcgi_cache_valid any 1m;
            add_header X-C $upstream_cache_status always;
        }

        location /scgi_cache/ {
            scgi_pass 127.0.0.1:8082;
            scgi_cache scgi;
            scgi_cache_key $uri;
            scgi_cache_valid any 1m;
            add_header X-C $upstream_cache_status always;
        }

        location /intercept/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_intercept_errors on;
            error_page 413 /page.html;
        }

        location /changed/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_intercept_errors on;
            error_page 413 =404 /page.html;
        }

        location = /page.html {
        }
    }
}

EOF

$t->write_file('page.html', 'page');
$t->run_daemon(\&daemon, port(8081), 1);
$t->run_daemon(\&daemon, port(8082), 0);
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

for my $at (qw/fastcgi kept scgi uwsgi/) {
	is(line("/$at/413_Early"), 'HTTP/1.1 413 Early', "$at, text");
	is(line("/$at/413_Early"), 'HTTP/1.1 413 Early', "$at, text again");
	is(line("/$at/200_Fine_by_me"), 'HTTP/1.1 200 Fine by me', "$at, 200");
	is(line("/$at/404"), 'HTTP/1.1 404 Not Found', "$at, code alone");
	is(line("/$at/404_Not_Found"), 'HTTP/1.1 404 Not Found', "$at, usual");
	is(line("/$at/299_X"), 'HTTP/1.1 299 X', "$at, unknown code");
	is(line("/$at/none"), 'HTTP/1.1 200 OK', "$at, no status");
}

for my $at (qw/fastcgi_cache scgi_cache/) {
	is(line("/$at/413_Early"), 'HTTP/1.1 413 Early MISS', "$at, miss");
	is(line("/$at/413_Early"), 'HTTP/1.1 413 Early HIT', "$at, hit");
	is(line("/$at/404"), 'HTTP/1.1 404 Not Found MISS', "$at, code alone");
}

is(line('/intercept/413_Early'), 'HTTP/1.1 413 Request Entity Too Large',
	'error page');
is(line('/changed/413_Early'), 'HTTP/1.1 404 Not Found',
	'error page, other code');

sub line {
	my ($uri) = @_;
	my $r = http("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n") // '';
	my ($line) = $r =~ /^([^\x0d]*)/;
	my ($c) = $r =~ /^X-C: (\w+)/m;
	return $line . (defined $c ? " $c" : '');
}

sub daemon {
	my ($port, $fastcgi) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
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

		my $req = '';
		while ($client->sysread($req, 4096, length $req)) {
			next unless $req =~ m!</\w+/(\w+)>!;
			my $status = $1 =~ tr/_/ /r;
			next if $fastcgi
				&& $req !~ /\x01\x05\x00\x01\x00\x00\x00\x00\z/;

			my $out = ($status eq 'none' ? '' : "Status: $status\x0d\x0a")
				. "Content-Type: text/plain\x0d\x0a"
				. "Content-Length: 2\x0d\x0a\x0d\x0aok";
			$out = pack('CCnnCx', 1, 6, 1, length $out, 0) . $out
				. pack('CCnnCx', 1, 3, 1, 8, 0) . pack('NCx3', 0, 0)
				if $fastcgi;

			print $client $out;
			last unless $fastcgi && $req =~ /^.{10}\x01/s;
			$req = '';
		}

		close $client;
		POSIX::_exit(0);
	}
}
