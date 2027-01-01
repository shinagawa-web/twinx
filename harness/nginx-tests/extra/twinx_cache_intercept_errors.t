#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi cache rewrite/)->plan(18);

$t->run_daemon(\&fastcgi_daemon, port(8082));
$t->waitforsocket('127.0.0.1:' . port(8082));

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    fastcgi_cache_path %%TESTDIR%%/fcgi   keys_zone=FCGI:1m;
    proxy_cache        NAME;
    proxy_cache_key    $arg_k;

    add_header X-C $upstream_cache_status always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_page 301 404 503 =200 /page;

        location /plain {
            proxy_pass http://127.0.0.1:8081/$arg_s;
            proxy_cache_valid any 1m;
        }
        location /on {
            proxy_pass http://127.0.0.1:8081/$arg_s;
            proxy_cache_valid any 1m;
            proxy_intercept_errors on;
        }
        location /stale {
            proxy_pass http://127.0.0.1:8081/500;
            proxy_cache_valid any 1m;
            proxy_cache_use_stale http_500;
            proxy_intercept_errors on;
        }
        location /background {
            proxy_pass http://127.0.0.1:8081/500;
            proxy_cache_use_stale updating;
            proxy_cache_background_update on;
            proxy_intercept_errors on;
        }
        location /revalidate {
            proxy_pass http://127.0.0.1:8081/304;
            proxy_cache_valid any 1m;
            proxy_cache_revalidate on;
            proxy_intercept_errors on;
        }
        location /bare {
            proxy_pass http://127.0.0.1:8081/$arg_s;
            error_page 410 /page;
        }
        location /fcgi {
            fastcgi_pass 127.0.0.1:8082;
            fastcgi_param REQUEST_URI $request_uri;
            fastcgi_cache FCGI;
            fastcgi_cache_key $arg_k;
            fastcgi_cache_valid any 1m;

            location /fcgi/on {
                fastcgi_pass 127.0.0.1:8082;
                fastcgi_intercept_errors on;
            }
        }
        location /page {
            return 200 page;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        proxy_cache  off;

        location /301 {
            return 301 http://localhost/b;
        }
        location /404 {
            return 404 cached;
        }
        location /503 {
            return 503 cached;
        }
        location /expired {
            add_header Last-Modified "Mon, 28 Sep 1970 06:00:00 GMT" always;
            add_header X-Accel-Expires @1 always;
            return 404 cached;
        }
        location /500 {
            return 500;
        }
        location /304 {
            return 304;
        }
    }
}

END

$t->run();

is(got('/plain?k=1&s=301'), '301 MISS http://localhost/b', 'stored, 301');
is(got('/on?k=1&s=301'), '301 HIT http://localhost/b', 'hit, 301');
is(got('/plain?k=2&s=404'), '404 MISS cached', 'stored, 404');
is(got('/on?k=2&s=404'), '404 HIT cached', 'hit, 404');
is(got('/plain?k=3&s=503'), '503 MISS cached', 'stored, 503');
is(got('/on?k=3&s=503'), '503 HIT cached', 'hit, 503');

is(got('/plain?k=4&s=expired'), '404 MISS cached', 'stored, expired');
is(got('/stale?k=4'), '404 STALE cached', 'stale');
is(got('/background?k=4'), '404 STALE cached', 'stale, background update');
is(got('/revalidate?k=4'), '404 REVALIDATED cached', 'revalidated');

is(got('/on?k=5&s=404'), '200 MISS page', 'intercepted');
is(got('/on?k=5&s=404'), '200 HIT page', 'intercepted, hit');
is(got('/plain?k=5&s=404'), '200 HIT page', 'intercepted, hit with interception off');
like(http_get('/bare?k=5&s=404'), qr/^HTTP\/1\.1 404 (?!.*cached).*<h1>404 Not Found/s,
	'intercepted, hit without error_page');

is(got('/fcgi?k=6'), '404 MISS cached', 'fastcgi, stored');
is(got('/fcgi/on?k=6'), '404 HIT cached', 'fastcgi, hit');
is(got('/fcgi/on?k=7'), '200 MISS page', 'fastcgi, intercepted');
is(got('/fcgi?k=7'), '200 HIT page', 'fastcgi, intercepted, hit with interception off');

sub got {
	my ($uri) = @_;
	my $r = http_get($uri) || '';
	my ($status) = $r =~ /^HTTP\/1\.1 (\d+)/ or return 'no answer';
	my ($state) = $r =~ /^X-C: (\w+)/m;
	my ($location) = $r =~ /^Location: ([^\x0d]*)/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return join ' ', $status, $state || '-', $location || $body;
}

sub fastcgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $out = "Status: 404 Not Found\x0d\x0aContent-Type: text/plain\x0d\x0a\x0d\x0acached";

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		while ((read($client, my $head, 8) || 0) == 8) {
			my (undef, $type, $id, $len, $pad) = unpack('CCnnC', $head);
			read($client, my $content, $len + $pad) if $len + $pad;
			next unless $type == 5 && $len == 0;

			print $client pack('CCnnCx', 1, 6, $id, length($out), 0) . $out
				. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);
			last;
		}

		close $client;
	}
}
