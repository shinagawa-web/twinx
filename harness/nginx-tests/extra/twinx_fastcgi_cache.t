#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the FastCGI cache
# directives of #751 (group B of #724, plan #736). A FastCGI responder
# written here numbers each answer it gives, sends Last-Modified and ETag,
# and answers a conditional request with 304. $upstream_cache_status in
# X-Cache-Status and the number in the body show what the cache did:
# fastcgi_cache_bypass answers from the backend and stores the answer,
# fastcgi_no_cache answers from the backend and does not store it,
# fastcgi_cache_methods caches POST, fastcgi_cache_min_uses stores an answer
# only on its second request, and fastcgi_cache_revalidate asks the backend
# with a conditional request once the answer expires and keeps the stored
# one on 304. Each has a row without the directive to compare.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(24)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Cache-Status $upstream_cache_status always;

        fastcgi_param REQUEST_METHOD $request_method;
        fastcgi_param REQUEST_URI $request_uri;
        fastcgi_cache one;
        fastcgi_cache_key $uri;
        fastcgi_cache_valid 200 1m;

        location /plain/ {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /bypass/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_bypass $arg_b;
        }

        location /nocache/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_no_cache $arg_n;
        }

        location /methods/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_methods POST;
        }

        location /minuses/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_min_uses 2;
        }

        location /revalidate/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_valid 200 1s;
            fastcgi_cache_revalidate on;
        }

        location /expire/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_valid 200 1s;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

# fastcgi_cache_bypass: the answer comes from the backend and is stored

my $first = get('/bypass/1');
like($first, qr/^MISS \d+$/, 'bypass first');
($first) = $first =~ /(\d+)/;
is(get('/bypass/1?b=1'), 'BYPASS ' . ($first + 1), 'bypass');
is(get('/bypass/1'), 'HIT ' . ($first + 1), 'bypass stores the answer');
is(get('/bypass/1?b=0'), 'HIT ' . ($first + 1), 'bypass with 0');

# fastcgi_no_cache: the answer comes from the backend and is not stored

my $n = get('/nocache/1?n=1');
like($n, qr/^MISS \d+$/, 'no_cache');
($n) = $n =~ /(\d+)/;
is(get('/nocache/1'), 'MISS ' . ($n + 1), 'no_cache did not store');
is(get('/nocache/1'), 'HIT ' . ($n + 1), 'stored without no_cache');

# fastcgi_cache_methods: POST is cached; without it, POST is not

$n = get('/methods/1', 'POST');
like($n, qr/^MISS \d+$/, 'methods POST');
($n) = $n =~ /(\d+)/;
is(get('/methods/1', 'POST'), "HIT $n", 'methods POST cached');
is(get('/methods/1'), "HIT $n", 'methods GET from the POST');

$n = get('/plain/post', 'POST');
like($n, qr/^- \d+$/, 'POST not cached');
($n) = $n =~ /(\d+)/;
is(get('/plain/post', 'POST'), '- ' . ($n + 1), 'POST not cached again');

# fastcgi_cache_min_uses: stored on the second request

$n = get('/minuses/1');
like($n, qr/^MISS \d+$/, 'min_uses first');
($n) = $n =~ /(\d+)/;
is(get('/minuses/1'), 'MISS ' . ($n + 1), 'min_uses second');
is(get('/minuses/1'), 'HIT ' . ($n + 1), 'min_uses third');

$n = get('/plain/1');
like($n, qr/^MISS \d+$/, 'no min_uses first');
($n) = $n =~ /(\d+)/;
is(get('/plain/1'), "HIT $n", 'no min_uses second');

# fastcgi_cache_revalidate: once expired, a conditional request which the
# backend answers with 304 keeps the stored answer; without it, the backend
# is asked plainly and its new answer is given

my $r = get('/revalidate/1');
like($r, qr/^MISS \d+$/, 'revalidate first');
($r) = $r =~ /(\d+)/;
my $e = get('/expire/1');
like($e, qr/^MISS \d+$/, 'expire first');
($e) = $e =~ /(\d+)/;

is(get('/revalidate/1'), "HIT $r", 'revalidate fresh');

select undef, undef, undef, 2.5;

is(get('/revalidate/1'), "REVALIDATED $r", 'revalidated');
like(http_get('/revalidate/1'), qr/ 200 .*ETag: "e1"/s, 'revalidated etag');

$n = get('/expire/1');
like($n, qr/^EXPIRED \d+$/, 'expired');
isnt(($n =~ /(\d+)/)[0], $e, 'expired new answer');

###############################################################################

# "<X-Cache-Status or -> <the number in the body>"

sub get {
	my ($uri, $method) = @_;
	$method //= 'GET';
	my $r = http(<<EOF);
$method $uri HTTP/1.0
Host: localhost
Content-Length: 0

EOF
	my ($status) = $r =~ /^X-Cache-Status: (.*?)\x0d$/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0an:(\d+)/;
	return ($status // '-') . ' ' . ($body // 'none');
}

###############################################################################

# Answers each request with a number, one more than the last, and
# Last-Modified and ETag; a request with If-None-Match or If-Modified-Since
# gets 304

sub fastcgi_daemon {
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
		my ($id, $params) = (1, '');

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			my $c = readn($client, $len + $pad);
			last unless defined $c;
			$params .= substr($c, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}

		my %p = parse_params($params);

		my $out;
		if (($p{HTTP_IF_NONE_MATCH} // '') ne ''
			|| ($p{HTTP_IF_MODIFIED_SINCE} // '') ne '')
		{
			$out = "Status: 304 Not Modified\r\n\r\n";

		} else {
			$count++;
			$out = "Status: 200 OK\r\nContent-Type: text/plain\r\n"
				. "Last-Modified: Mon, 02 Nov 2026 10:00:00 GMT\r\n"
				. "ETag: \"e1\"\r\n\r\nn:$count\n";
		}

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

		close $client;
	}
}

sub parse_params {
	my ($s) = @_;
	my %p;
	while (length $s) {
		my @l;
		for (1 .. 2) {
			my $b = unpack('C', $s);
			if ($b & 0x80) {
				push @l, unpack('N', $s) & 0x7fffffff;
				substr($s, 0, 4) = '';
			} else {
				push @l, $b;
				substr($s, 0, 1) = '';
			}
		}
		my $name = substr($s, 0, $l[0], '');
		$p{$name} = substr($s, 0, $l[1], '');
	}
	return %p;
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
