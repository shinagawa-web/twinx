#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(15);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=z:1m;
    proxy_cache_valid  200 1h;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / { }

        location /location/ {
            alias %%TESTDIR%%/;
            max_ranges 100;
        }

        location /cache/ {
            proxy_pass http://127.0.0.1:8080/;
            proxy_cache z;
        }

        location /cache/location/ {
            proxy_pass http://127.0.0.1:8080/;
            proxy_cache z;
            max_ranges 100;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        max_ranges 100;

        location / { }
    }

    include http.conf;
}

END

$t->write_file('http.conf', '');
$t->write_file('t.html', 'x' x 1000);
$t->run();

is(parts($t, 8080, '/t.html', 16, 50), '206 16', 'not set, 16 ranges');
is(parts($t, 8080, '/t.html', 17, 50), '200 0', 'not set, 17 ranges');

is(parts($t, 8080, '/location/t.html', 17, 50), '206 17', 'location');
is(parts($t, 8080, '/location/t.html', 100, 1), '206 100', 'location, max');
is(parts($t, 8080, '/location/t.html', 101, 1), '200 0', 'location, over max');
is(parts($t, 8080, '/location/t.html', 20, 50), '206 20',
	'location, as long as the file');
is(parts($t, 8080, '/location/t.html', 21, 50), '200 0',
	'location, longer than the file');

is(parts($t, 8081, '/t.html', 17, 50), '206 17', 'server');

http_get('/cache/t.html');
http_get('/cache/location/t.html');

is(parts($t, 8080, '/cache/t.html', 17, 50), '200 0', 'cache, not set');
is(parts($t, 8080, '/cache/location/t.html', 17, 50), '206 17',
	'cache, location');
is(parts($t, 8080, '/cache/location/t.html', 101, 1), '200 0',
	'cache, over max');

$t->stop();
$t->write_file('http.conf', 'max_ranges 100;');
$t->run();

is(parts($t, 8080, '/t.html', 17, 50), '206 17', 'http');
is(parts($t, 8080, '/t.html', 101, 1), '200 0', 'http, over max');
is(parts($t, 8080, '/cache/t.html', 17, 50), '206 17', 'cache, http');
is(parts($t, 8080, '/cache/t.html', 101, 1), '200 0',
	'cache, http, over max');

sub parts {
	my ($t, $port, $uri, $n, $size) = @_;
	my $ranges = join ',', map {
		my $from = $_ * $size % 1000;
		$from . '-' . ($from + $size - 1)
	} 0 .. $n - 1;

	my $r = http(<<END, PeerAddr => '127.0.0.1:' . port($port));
GET $uri HTTP/1.1
Host: localhost
Connection: close
Range: bytes=$ranges

END

	my ($status) = $r =~ /^HTTP\/1\.1 (\d+)/;
	my $parts = () = $r =~ /^Content-Range: bytes /mg;
	return "$status $parts";
}
