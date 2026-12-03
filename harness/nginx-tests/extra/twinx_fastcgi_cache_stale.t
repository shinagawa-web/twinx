#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the FastCGI cache lock
# and stale directives of #752 (group B of #724, plan #736). A FastCGI
# responder written here counts the requests for each path and answers with
# that count, after a delay and with a status the query string asks for, so
# $upstream_cache_status and the body show whether a request was answered
# from the cache, waited for a lock, or went to the responder.
# fastcgi_cache_use_stale answers with an expired entry when the responder
# fails or while it is updated, fastcgi_cache_background_update answers with
# it at once while a subrequest updates it, fastcgi_cache_lock makes a second
# request wait for the first, fastcgi_cache_lock_timeout and
# fastcgi_cache_lock_age end that wait early, and
# fastcgi_cache_max_range_offset keeps a range request from far into the
# file out of the cache.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use POSIX ();

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_start http_end /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(17)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    fastcgi_cache        NAME;
    fastcgi_cache_key    $uri;
    fastcgi_cache_valid  200 1s;

    fastcgi_param  DOCUMENT_URI  $uri;
    fastcgi_param  QUERY_STRING  $query_string;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location / {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /error {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_use_stale error;
        }

        location /http_500 {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_use_stale http_500;
        }

        location /updating {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_use_stale updating;
        }

        location /background {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_use_stale updating;
            fastcgi_cache_background_update on;
        }

        location /lock {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_lock on;
        }

        location /lock_timeout {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_lock on;
            fastcgi_cache_lock_timeout 300ms;
        }

        location /lock_age {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_lock on;
            fastcgi_cache_lock_age 300ms;
        }

        location /range_offset {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_max_range_offset 2;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

my $keep = 'h=Cache-Control:+max-age=60';

# entries that expire after 1s

state($_) for qw!/plain /error /error_500 /http_500 /plain_500 /updating
	/background!;

select undef, undef, undef, 2.5;

# fastcgi_cache_use_stale: a responder that closes the connection, or answers
# 500, is answered with the expired entry only where use_stale names it

is(state('/plain?c=none'), '502 EXPIRED', 'no use_stale, error');
is(state('/error?c=none'), 'STALE 1', 'use_stale error');
is(state('/error_500?s=500+X'), '500 EXPIRED 2',
	'use_stale error, not http_500');
is(state('/plain_500?s=500+X'), '500 EXPIRED 2', 'no use_stale, 500');
is(state('/http_500?s=500+X'), 'STALE 1', 'use_stale http_500');

# fastcgi_cache_use_stale updating: a second request while the entry is
# updated gets the expired entry

is(join(', ', during("/updating?$keep&d=2", '/updating')),
	'UPDATING 1, EXPIRED 2', 'use_stale updating');

# fastcgi_cache_background_update: the request that finds the entry expired
# gets it at once, and a subrequest updates it

is(state("/background?$keep&d=1"), 'STALE 1', 'background update');

select undef, undef, undef, 2;

is(state('/background'), 'HIT 2', 'background update, updated');

# fastcgi_cache_lock: a second request for an entry being written waits for
# it, and without the lock goes to the responder too

is(join(', ', during("/plain_lock?$keep&d=2", '/plain_lock')),
	'MISS 2, MISS 1', 'no lock');
is(join(', ', during("/lock?$keep&d=2", '/lock')), 'HIT 1, MISS 1', 'lock');

# fastcgi_cache_lock_timeout: the second request stops waiting after 300ms,
# goes to the responder, and its answer is not cached

is(join(', ', during("/lock_timeout?$keep&d=2", '/lock_timeout')),
	'MISS 2, MISS 1', 'lock timeout');
is(state('/lock_timeout'), 'HIT 1', 'lock timeout, cached once');

# fastcgi_cache_lock_age: the second request takes the lock after 300ms and
# goes to the responder

is(join(', ', during("/lock_age?$keep&d=3", "/lock_age?$keep")),
	'MISS 2, MISS 1', 'lock age');

# fastcgi_cache_max_range_offset: a range request from past the offset goes
# to the responder, and its answer is not cached

is(state('/range?b=0123456789', 'Range: bytes=5-'), 'MISS 0123456789',
	'range, no max offset');
is(state('/range'), 'HIT 0123456789', 'range, no max offset, cached');
is(state('/range_offset?b=0123456789', 'Range: bytes=5-'), 'MISS 0123456789',
	'max range offset');
is(state('/range_offset?b=0123456789'), 'MISS 0123456789',
	'max range offset, not cached');

###############################################################################

sub get {
	my ($uri, $extra) = @_;
	$extra = defined $extra ? "$extra\n" : '';
	my $r = http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close
$extra
EOF
	return defined $r ? $r : '';
}

sub field {
	my ($r, $name) = @_;
	return join ', ', $r =~ /^$name: ([^\x0d]*)\x0d$/gmi;
}

sub brief {
	my ($r) = @_;
	$r =~ /^HTTP\/1\.1 (\d+)/ or return 'no answer';
	my $status = $1;
	my $body = $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : '';
	$body = '' if $body =~ /^<html>/;
	return join ' ', grep { $_ ne '' } $status eq '200' ? '' : $status,
		field($r, 'X-C'), $body;
}

sub state {
	return brief(get(@_));
}

# the answer to a second request sent while the first waits for the
# responder, and the answer to the first

sub during {
	my ($first, $second) = @_;
	my $s = http_start("GET $first HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n");
	select undef, undef, undef, 0.2;
	my $r = state($second);
	return ($r, brief(($s && http_end($s)) || ''));
}

###############################################################################

# Reads a request, counts it for its DOCUMENT_URI, and answers in a child
# process. The query string: s=<status>, b=<body> (the count by default),
# d=<seconds> to wait, h=<header field>, c=none to close without answering.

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
	local $SIG{CHLD} = 'IGNORE';

	my %count;

	while (my $client = $server->accept()) {
		my ($id, $params) = (1, '');

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			my $data = readn($client, $len + $pad);
			last unless defined $data;
			$params .= substr($data, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}

		my %p = names($params);
		my $n = ++$count{$p{DOCUMENT_URI} // ''};

		my $pid = fork();

		if (defined $pid && $pid == 0) {
			answer($client, $id, $n, map { tr/+/ /; s/%(..)/chr(hex($1))/ger }
				split /&/, $p{QUERY_STRING} // '');
			POSIX::_exit(0);
		}

		close $client;
	}
}

# FastCGI name-value pairs

sub names {
	my ($data) = @_;
	my %p;
	while (length $data) {
		my @len;
		for (1 .. 2) {
			my $l = unpack('C', $data);
			if ($l & 0x80) {
				$l = unpack('N', $data) & 0x7fffffff;
				substr($data, 0, 4) = '';
			} else {
				substr($data, 0, 1) = '';
			}
			push @len, $l;
		}
		my $name = substr($data, 0, $len[0], '');
		$p{$name} = substr($data, 0, $len[1], '');
	}
	return %p;
}

sub answer {
	my ($client, $id, $n, @args) = @_;

	my ($status, $body, $end, $delay, $fields) = ('200 OK', $n, '', 0, '');

	for (@args) {
		$status = $1 if /^s=(.*)/;
		$body = $1 if /^b=(.*)/;
		$end = $1 if /^c=(.*)/;
		$delay = $1 if /^d=(.*)/;
		$fields .= "$1\r\n" if /^h=(.*)/;
	}

	select undef, undef, undef, $delay if $delay;
	return if $end eq 'none';

	my $out = "Status: $status\r\nContent-Type: text/plain\r\n"
		. 'Content-Length: ' . length($body) . "\r\n$fields\r\n" . $body;

	print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
		. pack('CCnnCx', 1, 6, $id, 0, 0)
		. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

	close $client;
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
