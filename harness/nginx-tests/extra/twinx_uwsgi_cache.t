#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the uwsgi cache zone,
# key and validity directives of #740 (group B of #724, plan #736). A uwsgi
# responder written here numbers each answer it gives, and answers 404 for a
# URI with /404 in it. $upstream_cache_status in X-Cache-Status and the
# number in the body show what the cache did: uwsgi_cache and
# uwsgi_cache_path store an answer in a zone (in a file named by the md5 of
# the key, under the levels of the path), uwsgi_cache_key decides which
# requests share it, uwsgi_cache_valid decides which statuses are stored and
# for how long, uwsgi_cache_bypass answers from the backend and stores the
# answer, uwsgi_no_cache answers from the backend and does not store it,
# uwsgi_cache_methods caches POST, and uwsgi_cache_min_uses stores an answer
# only on its second request. Each has a row without the directive to
# compare.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Digest::MD5 qw/ md5_hex /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http uwsgi cache/)->plan(40)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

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

###############################################################################

my $n;

# uwsgi_cache: the answer is stored and given again; with "off" it is not

$n = num(get('/plain/1'), qr/^200 MISS \d+$/, 'cache first');
is(get('/plain/1'), "200 HIT $n", 'cache hit');

$n = num(get('/cacheoff/1'), qr/^200 - \d+$/, 'cache off');
is(get('/cacheoff/1'), '200 - ' . ($n + 1), 'cache off again');

# uwsgi_cache_path: levels=1:2 places the file by the md5 of the key; the
# second zone keeps its own answers for the same key, in its own directory

my $md5 = md5_hex('/plain/1');
ok(-f $t->testdir() . '/cache/' . substr($md5, -1) . '/'
	. substr($md5, -3, 2) . "/$md5", 'cache path levels');

$n = num(get('/zone1/a'), qr/^200 MISS \d+$/, 'zone one');
is(get('/zone2/b'), '200 MISS ' . ($n + 1), 'zone two does not share');
is(get('/zone2/c'), '200 HIT ' . ($n + 1), 'zone two hit');
is(get('/zone1/d'), "200 HIT $n", 'zone one hit');
ok(-f $t->testdir() . '/cache2/' . md5_hex('/plain/zone'),
	'cache path without levels');

# uwsgi_cache_key: $uri shares the answer across arguments, $request_uri
# does not

$n = num(get('/plain/key?a=1'), qr/^200 MISS \d+$/, 'key uri first');
is(get('/plain/key?a=2'), "200 HIT $n", 'key uri other args');

$n = num(get('/keyargs/1?a=1'), qr/^200 MISS \d+$/, 'key request_uri first');
is(get('/keyargs/1?a=2'), '200 MISS ' . ($n + 1),
	'key request_uri other args');
is(get('/keyargs/1?a=1'), "200 HIT $n", 'key request_uri same args');

# uwsgi_cache_valid: "200 1m" does not store a 404; "404 1m" stores it and
# not a 200; "any" stores a 404; a time alone stores a 200 for that time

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

# uwsgi_cache_bypass: the answer comes from the backend and is stored

$n = num(get('/bypass/1'), qr/^200 MISS \d+$/, 'bypass first');
is(get('/bypass/1?b=1'), '200 BYPASS ' . ($n + 1), 'bypass');
is(get('/bypass/1'), '200 HIT ' . ($n + 1), 'bypass stores the answer');
is(get('/bypass/1?b=0'), '200 HIT ' . ($n + 1), 'bypass with 0');

# uwsgi_no_cache: the answer comes from the backend and is not stored

$n = num(get('/nocache/1?n=1'), qr/^200 MISS \d+$/, 'no_cache');
is(get('/nocache/1'), '200 MISS ' . ($n + 1), 'no_cache did not store');
is(get('/nocache/1'), '200 HIT ' . ($n + 1), 'stored without no_cache');

# uwsgi_cache_methods: POST is cached; without it, POST is not

$n = num(get('/methods/1', 'POST'), qr/^200 MISS \d+$/, 'methods POST');
is(get('/methods/1', 'POST'), "200 HIT $n", 'methods POST cached');

$n = num(get('/plain/post', 'POST'), qr/^200 - \d+$/, 'POST not cached');
is(get('/plain/post', 'POST'), '200 - ' . ($n + 1), 'POST not cached again');

# uwsgi_cache_min_uses: stored on the second request

$n = num(get('/minuses/1'), qr/^200 MISS \d+$/, 'min_uses first');
is(get('/minuses/1'), '200 MISS ' . ($n + 1), 'min_uses second');
is(get('/minuses/1'), '200 HIT ' . ($n + 1), 'min_uses third');

# uwsgi_cache_valid with a time alone: expired after it, a new answer

select undef, undef, undef, 2.5;

like(get('/validshort/1'), qr/^200 EXPIRED (?!$s$)\d+$/, 'valid 1s expired');

###############################################################################

# checks the answer against a pattern and returns its number

sub num {
	my ($r, $re, $name) = @_;
	like($r, $re, $name);
	my ($n) = $r =~ /(\d+)$/;
	return $n // 0;
}

# "<status> <X-Cache-Status or -> <the number in the body>"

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

###############################################################################

# reads the uwsgi request (a 4-byte header, the vars, then CONTENT_LENGTH
# bytes of body) and answers with a number, one more than the last; a URI
# with /404 in it gets 404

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

###############################################################################
