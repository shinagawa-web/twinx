#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Digest::MD5 qw/ md5_hex /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http uwsgi cache/)->plan(42)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format status '$uri $status';

    uwsgi_cache_path %%TESTDIR%%/cache levels=1:2 keys_zone=one:1m;
    uwsgi_cache_path %%TESTDIR%%/cache2 keys_zone=two:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Cache-Status $upstream_cache_status always;

        # nginx sends no uwsgi vars of its own: the responder reads these
        uwsgi_param REQUEST_METHOD $request_method;
        uwsgi_param REQUEST_URI $request_uri;
        uwsgi_param CONTENT_LENGTH $content_length;

        uwsgi_cache one;
        uwsgi_cache_key $uri;
        uwsgi_cache_valid 200 1m;

        location /plain/ {
            uwsgi_pass 127.0.0.1:8081;
        }

        location /cacheoff/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache off;
        }

        location /zone1/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_key /plain/zone;
        }

        location /zone2/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache two;
            uwsgi_cache_key /plain/zone;
        }

        location /keyargs/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_key $request_uri;
        }

        location /valid404/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_valid 404 1m;
        }

        location /validany/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_valid any 1m;
        }

        location /validshort/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_valid 1s;
        }

        location /bypass/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_bypass $arg_b;
        }

        location /nocache/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_no_cache $arg_n;
        }

        location /methods/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_methods POST;
        }

        location /gone/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_temp_path %%TESTDIR%%/gone 1 2;
            access_log %%TESTDIR%%/gone.log status;
        }

        location /minuses/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_min_uses 2;
        }
    }
}

EOF

$t->run_daemon(\&uwsgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $n;

$n = num(get('/plain/1'), qr/^200 MISS \d+$/, 'cache first');
is(get('/plain/1'), "200 HIT $n", 'cache hit');

$n = num(get('/cacheoff/1'), qr/^200 - \d+$/, 'cache off');
is(get('/cacheoff/1'), '200 - ' . ($n + 1), 'cache off again');

my $md5 = md5_hex('/plain/1');
ok(-f $t->testdir() . '/cache/' . substr($md5, -1) . '/'
	. substr($md5, -3, 2) . "/$md5", 'cache path levels');

$n = num(get('/zone1/a'), qr/^200 MISS \d+$/, 'zone one');
is(get('/zone2/b'), '200 MISS ' . ($n + 1), 'zone two does not share');
is(get('/zone2/c'), '200 HIT ' . ($n + 1), 'zone two hit');
is(get('/zone1/d'), "200 HIT $n", 'zone one hit');
ok(-f $t->testdir() . '/cache2/' . md5_hex('/plain/zone'),
	'cache path without levels');

$n = num(get('/plain/key?a=1'), qr/^200 MISS \d+$/, 'key uri first');
is(get('/plain/key?a=2'), "200 HIT $n", 'key uri other args');

$n = num(get('/keyargs/1?a=1'), qr/^200 MISS \d+$/, 'key request_uri first');
is(get('/keyargs/1?a=2'), '200 MISS ' . ($n + 1),
	'key request_uri other args');
is(get('/keyargs/1?a=1'), "200 HIT $n", 'key request_uri same args');

$n = num(get('/plain/404'), qr/^404 MISS \d+$/, 'valid 200, 404 first');
is(get('/plain/404'), '404 MISS ' . ($n + 1), 'valid 200, 404 not stored');

$n = num(get('/valid404/404'), qr/^404 MISS \d+$/, 'valid 404 first');
is(get('/valid404/404'), "404 HIT $n", 'valid 404 stored');
$n = num(get('/valid404/ok'), qr/^200 MISS \d+$/, 'valid 404, 200 first');
is(get('/valid404/ok'), '200 MISS ' . ($n + 1), 'valid 404, 200 not stored');

$n = num(get('/validany/404'), qr/^404 MISS \d+$/, 'valid any 404 first');
is(get('/validany/404'), "404 HIT $n", 'valid any 404 stored');

my $s = num(get('/validshort/1'), qr/^200 MISS \d+$/, 'valid 1s first');
is(get('/validshort/1'), "200 HIT $s", 'valid 1s fresh');

$n = num(get('/bypass/1'), qr/^200 MISS \d+$/, 'bypass first');
is(get('/bypass/1?b=1'), '200 BYPASS ' . ($n + 1), 'bypass');
is(get('/bypass/1'), '200 HIT ' . ($n + 1), 'bypass stores the answer');
is(get('/bypass/1?b=0'), '200 HIT ' . ($n + 1), 'bypass with 0');

$n = num(get('/nocache/1?n=1'), qr/^200 MISS \d+$/, 'no_cache');
is(get('/nocache/1'), '200 MISS ' . ($n + 1), 'no_cache did not store');
is(get('/nocache/1'), '200 HIT ' . ($n + 1), 'stored without no_cache');

$n = num(get('/methods/1', 'POST'), qr/^200 MISS \d+$/, 'methods POST');
is(get('/methods/1', 'POST'), "200 HIT $n", 'methods POST cached');

$n = num(get('/plain/post', 'POST'), qr/^200 - \d+$/, 'POST not cached');
is(get('/plain/post', 'POST'), '200 - ' . ($n + 1), 'POST not cached again');

$n = num(get('/minuses/1'), qr/^200 MISS \d+$/, 'min_uses first');
is(get('/minuses/1'), '200 MISS ' . ($n + 1), 'min_uses second');
is(get('/minuses/1'), '200 HIT ' . ($n + 1), 'min_uses third');

select undef, undef, undef, 2.5;

like(get('/validshort/1'), qr/^200 EXPIRED (?!$s$)\d+$/, 'valid 1s expired');

rmdir $t->testdir() . '/gone';
is(http_get('/gone/1') // '', '', 'use_temp_path=on, temp path gone, no answer');
like(logged($t, 'gone.log'), qr{^/gone/1 200$}m, 'use_temp_path=on, temp path gone, upstream status logged');

sub logged {
	my ($t, $name) = @_;
	my $d = $t->testdir();
	for (1 .. 50) {
		last if -s "$d/$name";
		select undef, undef, undef, 0.1;
	}
	return $t->read_file($name);
}

sub num {
	my ($r, $re, $name) = @_;
	like($r, $re, $name);
	my ($n) = $r =~ /(\d+)$/;
	return $n // 0;
}

sub get {
	my ($uri, $method) = @_;
	$method //= 'GET';
	my $r = http(<<EOF);
$method $uri HTTP/1.0
Host: localhost
Content-Length: 0

EOF
	my ($code) = $r =~ /^HTTP\/1\.\d (\d+)/;
	my ($status) = $r =~ /^X-Cache-Status: (.*?)\x0d$/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0an:(\d+)/;
	return ($code // 'none') . ' ' . ($status // '-') . ' '
		. ($body // 'none');
}

sub uwsgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $count = 0;

	while (my $client = $server->accept()) {
		my $h = readn($client, 4);
		next unless defined $h;
		my (undef, $size) = unpack('Cv', $h);
		my $vars = readn($client, $size);
		next unless defined $vars;

		my %vars;
		while (length $vars >= 4) {
			my $kl = unpack('v', substr($vars, 0, 2, ''));
			my $k = substr($vars, 0, $kl, '');
			my $vl = unpack('v', substr($vars, 0, 2, ''));
			$vars{$k} = substr($vars, 0, $vl, '');
		}

		my $len = $vars{CONTENT_LENGTH} || 0;
		readn($client, $len) if $len;

		$count++;
		my $status = ($vars{REQUEST_URI} // '') =~ m{/404}
			? '404 Not Found' : '200 OK';

		print $client "HTTP/1.0 $status\r\nContent-Type: text/plain\r\n\r\n"
			. "n:$count\n";

		close $client;
	}
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
