#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';

my $t = Test::Nginx->new()->has(qw/http http_v2 fastcgi cache/)->plan(17)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_param REQUEST_URI $request_uri;

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082 http2;
        server_name  localhost;

        location /default {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /pass_server {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_pass_header Server;
        }

        location /hide_server {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_hide_header Server;
        }

        location /hide_both {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_hide_header Server;
            fastcgi_hide_header Date;
        }

        location /cache {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_key $uri;
            fastcgi_cache_valid 200 1m;
            fastcgi_force_ranges on;
            add_header X-Cache $upstream_cache_status;
        }

        location /cache_hide {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_key /cache;
            fastcgi_hide_header Server;
            fastcgi_hide_header Date;
            add_header X-Cache $upstream_cache_status;
        }

        location /intercept {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_intercept_errors on;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $up = 'server: upstream, date: upstream';
my $own = 'server: own, date: own';

is(sent(http_get('/default')), "200 $up", 'default');
is(sent(http_get('/default/none')), "200 $own", 'not sent');
is(sent(http_get('/default/date')), '200 server: own, date: upstream',
	'only date sent');
is(sent(http_get('/pass_server')), "200 $up", 'pass server');
is(sent(http_get('/hide_server')), '200 server: own, date: upstream',
	'hide server');
is(sent(http_get('/hide_both')), "200 $own", 'hide both');
is(sent(http_head('/default')), "200 $up", 'head');

is(sent(http_get('/cache')), "200 $up MISS", 'cache miss');
is(sent(http_get('/cache')), "200 $up HIT", 'cache hit');
is(sent(http_get('/cache_hide')), "200 $own HIT", 'cache hit, hide both');
is(sent(range('bytes=1-1')), "206 $up HIT", 'cache hit, range');
is(sent(range('bytes=9-')), "416 $up HIT", 'cache hit, range not satisfiable');

is(sent(http_get('/default/fail')), "502 $own", 'upstream fails');
is(sent(http_get('/default/error')), "503 $up", 'error of upstream');
is(sent(http_get('/intercept/error')), "503 $up", 'error intercepted');

is(h2_sent('/default'), $up, 'http2 - default');
is(h2_sent('/hide_both'), $own, 'http2 - hide both');

sub range {
	my ($range) = @_;
	return http("GET /cache HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\nRange: $range\r\n\r\n");
}

sub sent {
	my ($r) = @_;
	my ($status) = $r =~ m!^HTTP/1.1 (\d+)!;
	my ($cache) = $r =~ /^X-Cache: (\w+)/m;
	my @server = $r =~ /^Server: (.*?)\x0d$/mgi;
	my @date = $r =~ /^Date: (.*?)\x0d$/mgi;
	return "$status " . whose(\@server, \@date)
		. (defined $cache ? " $cache" : '');
}

sub h2_sent {
	my ($uri) = @_;
	my $s = Test::Nginx::HTTP2->new(port(8082));
	my $sid = $s->new_stream({ path => $uri });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my ($server, $date) = map { ref $_ ? $_ : [ $_ // () ] }
		@{$frame->{headers}}{qw/server date/};
	return whose($server, $date);
}

sub whose {
	my ($server, $date_sent) = @_;
	my @server = map { $_ eq 'APP' ? 'upstream' : 'own' } @$server;
	my @date = map { $_ eq $date ? 'upstream' : 'own' } @$date_sent;
	return "server: @server, date: @date";
}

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

	while (my $client = $server->accept()) {
		my ($id, $params) = (1, '');

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			my $rec = readn($client, $len + $pad);
			last unless defined $rec;
			$params .= substr($rec, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}

		if ($params =~ m!/fail!) {
			close $client;
			next;
		}

		my $out = 'Status: '
			. ($params =~ m!/error! ? '503 Busy' : '200 OK') . "\r\n"
			. "Content-Length: 2\r\n"
			. ($params =~ m!/none|/date! ? '' : "Server: APP\r\n")
			. ($params =~ m!/none! ? '' : "Date: $date\r\n")
			. "\r\nok";

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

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
