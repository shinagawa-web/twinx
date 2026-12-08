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

my $t = Test::Nginx->new()->has(qw/http scgi cache/)->plan(26)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format status '$uri $status';

    scgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Cache-Status $upstream_cache_status always;

        scgi_cache one;
        scgi_cache_key $uri;
        scgi_cache_valid 200 1m;

        location /plain/ {
            scgi_pass 127.0.0.1:8081;
        }

        location /bypass/ {
            scgi_pass 127.0.0.1:8082;
            scgi_cache_bypass $arg_b;
        }

        location /nocache/ {
            scgi_pass 127.0.0.1:8083;
            scgi_no_cache $arg_n;
        }

        location /methods/ {
            scgi_pass 127.0.0.1:8084;
            scgi_cache_methods POST;
        }

        location /minuses/ {
            scgi_pass 127.0.0.1:8085;
            scgi_cache_min_uses 2;
        }

        location /revalidate/ {
            scgi_pass 127.0.0.1:8086;
            scgi_cache_valid 200 1s;
            scgi_cache_revalidate on;
        }

        location /gone/ {
            scgi_pass 127.0.0.1:8081;
            scgi_temp_path %%TESTDIR%%/gone 1 2;
            access_log %%TESTDIR%%/gone.log status;
        }

        location /expire/ {
            scgi_pass 127.0.0.1:8087;
            scgi_cache_valid 200 1s;
        }
    }
}

EOF

$t->run_daemon(\&scgi_daemon, port($_)) for 8081 .. 8087;
$t->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081 .. 8087;

my $first = get('/bypass/1');
like($first, qr/^MISS \d+$/, 'bypass first');
($first) = $first =~ /(\d+)/;
is(get('/bypass/1?b=1'), 'BYPASS ' . ($first + 1), 'bypass');
is(get('/bypass/1'), 'HIT ' . ($first + 1), 'bypass stores the answer');
is(get('/bypass/1?b=0'), 'HIT ' . ($first + 1), 'bypass with 0');

my $n = get('/nocache/1?n=1');
like($n, qr/^MISS \d+$/, 'no_cache');
($n) = $n =~ /(\d+)/;
is(get('/nocache/1'), 'MISS ' . ($n + 1), 'no_cache did not store');
is(get('/nocache/1'), 'HIT ' . ($n + 1), 'stored without no_cache');

$n = get('/methods/1', 'POST');
like($n, qr/^MISS \d+$/, 'methods POST');
($n) = $n =~ /(\d+)/;
is(get('/methods/1', 'POST'), "HIT $n", 'methods POST cached');
is(get('/methods/1'), "HIT $n", 'methods GET from the POST');

$n = get('/plain/post', 'POST');
like($n, qr/^- \d+$/, 'POST not cached');
($n) = $n =~ /(\d+)/;
is(get('/plain/post', 'POST'), '- ' . ($n + 1), 'POST not cached again');

$n = get('/minuses/1');
like($n, qr/^MISS \d+$/, 'min_uses first');
($n) = $n =~ /(\d+)/;
is(get('/minuses/1'), 'MISS ' . ($n + 1), 'min_uses second');
is(get('/minuses/1'), 'HIT ' . ($n + 1), 'min_uses third');

$n = get('/plain/1');
like($n, qr/^MISS \d+$/, 'no min_uses first');
($n) = $n =~ /(\d+)/;
is(get('/plain/1'), "HIT $n", 'no min_uses second');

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

sub scgi_daemon {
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

	CLIENT: while (my $client = $server->accept()) {
		my $len = '';
		while (1) {
			my $c = readn($client, 1);
			next CLIENT unless defined $c;
			last if $c eq ':';
			$len .= $c;
		}

		my $headers = readn($client, $len + 1);
		next CLIENT unless defined $headers;
		my %h = split /\x00/, substr($headers, 0, $len);
		my $body = $h{CONTENT_LENGTH} || 0;
		next CLIENT if $body && !defined readn($client, $body);

		my $out;
		if (($h{HTTP_IF_NONE_MATCH} // '') ne ''
			|| ($h{HTTP_IF_MODIFIED_SINCE} // '') ne '')
		{
			$out = "Status: 304 Not Modified\r\n\r\n";

		} else {
			$count++;
			$out = "Status: 200 OK\r\nContent-Type: text/plain\r\n"
				. "Last-Modified: Mon, 02 Nov 2026 10:00:00 GMT\r\n"
				. "ETag: \"e1\"\r\n\r\nn:$count\n";
		}

		print $client $out;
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
