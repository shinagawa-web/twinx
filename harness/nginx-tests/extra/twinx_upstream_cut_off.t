#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: answers whose upstream
# connection fails after the head (#1036). The upstream servers written here
# answer a head without Content-Length and the body "partial", then either
# reset the connection or close it. The answer goes to an HTTP/1.1 client
# chunked; nginx ends it with the last chunk when the upstream's end is the
# answer's end, and otherwise cuts it off: it closes the connection without
# the last chunk. That holds for proxy, fastcgi, scgi and uwsgi, buffered and
# not:
# - a reset always cuts the answer off;
# - the end of the connection ends an answer without length (proxy, scgi,
#   uwsgi, and fastcgi, even before FCGI_END_REQUEST), but cuts off a chunked
#   proxied answer before its last chunk, and a buffered FastCGI answer with
#   fastcgi_keep_conn, where nginx still waits for a record.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_LINGER /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

# each row: the upstream's protocol, how its connection ends, the port of the
# server answering so, and per location below whether the answer is cut off

my @servers = (
	[ 'http', 'reset', 8081 ],
	[ 'http', 'close', 8082 ],
	[ 'chunked', 'close', 8083 ],
	[ 'scgi', 'reset', 8084 ],
	[ 'scgi', 'close', 8085 ],
	[ 'uwsgi', 'reset', 8086 ],
	[ 'uwsgi', 'close', 8087 ],
	[ 'fastcgi', 'reset', 8088 ],
	[ 'fastcgi', 'close', 8089 ],
);

my %pass = (
	http => 'proxy_pass http://', chunked => 'proxy_pass http://',
	scgi => 'scgi_pass ', uwsgi => 'uwsgi_pass ', fastcgi => 'fastcgi_pass ',
);

my %buffering = (
	http => 'proxy_buffering', chunked => 'proxy_buffering',
	scgi => 'scgi_buffering', uwsgi => 'uwsgi_buffering',
	fastcgi => 'fastcgi_buffering',
);

# each case: the location, its directives, and whether the answer is cut off

my @cases;

for my $s (@servers) {
	my ($proto, $end, $port) = @$s;
	my $pass = "$pass{$proto}127.0.0.1:%%PORT_${port}%%;";

	for my $buffering ('on', 'off') {
		my $cut = $end eq 'reset' || $proto eq 'chunked';
		push @cases, [ "/$proto/$end/$buffering",
			"$pass $buffering{$proto} $buffering;", $cut ];

		next unless $proto eq 'fastcgi';

		$cut = $end eq 'reset' || $buffering eq 'on';
		push @cases, [ "/$proto/$end/$buffering/keep",
			"$pass fastcgi_buffering $buffering; fastcgi_keep_conn on;",
			$cut ];
	}
}

my $locations = join '', map { <<EOF } @cases;
        location $_->[0] {
            $_->[1]
        }

EOF

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi/)
	->write_file_expand('nginx.conf', <<EOF);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

EOF

$t->run_daemon(\&daemon, port($_->[2]), $_->[0], $_->[1]) for @servers;
$t->plan(scalar @cases)->run();
$t->waitforsocket('127.0.0.1:' . port($_->[2])) for @servers;

###############################################################################

for my $c (@cases) {
	my ($uri, undef, $cut) = @$c;
	my $r = http(<<EOF);
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOF

	my $chunked = $r =~ /^HTTP\/1.1 200 .*Transfer-Encoding: chunked\x0d\x0a/s;
	my $ended = $r =~ /\x0d\x0a7\x0d\x0apartial\x0d\x0a0\x0d\x0a\x0d\x0a\z/;
	my $last = $r =~ /\x0d\x0a0\x0d\x0a\x0d\x0a\z/;

	if ($cut) {
		ok($chunked && !$last, "$uri cut off");
	} else {
		ok($chunked && $ended, "$uri ended");
	}
}

###############################################################################

sub readn {
	my ($s, $n) = @_;
	my $buf = '';

	while (length($buf) < $n) {
		my $got = $s->sysread($buf, $n - length($buf), length($buf));
		return undef unless $got;
	}

	return $buf;
}

# reads the request as the protocol frames it, answers the head and the body
# apart, then resets or closes the connection

sub daemon {
	my ($port, $proto, $end) = @_;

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
		$client->autoflush(1);

		my ($head, $body);

		if ($proto eq 'http' || $proto eq 'chunked') {
			my $req = '';
			while ($req !~ /\x0d\x0a\x0d\x0a/) {
				last unless $client->sysread($req, 1024, length($req));
			}

			if ($proto eq 'http') {
				$head = "HTTP/1.1 200 OK\x0d\x0aContent-Type: text/plain"
					. "\x0d\x0aConnection: close\x0d\x0a\x0d\x0a";
				$body = 'partial';
			} else {
				$head = "HTTP/1.1 200 OK\x0d\x0aContent-Type: text/plain"
					. "\x0d\x0aTransfer-Encoding: chunked\x0d\x0a\x0d\x0a";
				$body = "7\x0d\x0apartial\x0d\x0a";
			}

		} elsif ($proto eq 'scgi') {
			my $len = '';
			while (defined(my $c = readn($client, 1))) {
				last if $c eq ':';
				$len .= $c;
			}
			readn($client, $len + 1) if length $len;
			$head = "Status: 200 OK\x0d\x0aContent-Type: text/plain"
				. "\x0d\x0a\x0d\x0a";
			$body = 'partial';

		} elsif ($proto eq 'uwsgi') {
			my $h = readn($client, 4);
			readn($client, unpack('x v', $h)) if defined $h;
			$head = "Status: 200 OK\x0d\x0aContent-Type: text/plain"
				. "\x0d\x0a\x0d\x0a";
			$body = 'partial';

		} else {
			my $req = '';
			while ($req !~ /\x01\x05\x00\x01\x00\x00\x00\x00\z/) {
				last unless $client->sysread($req, 1024, length($req));
			}
			$head = fastcgi_stdout("Content-Type: text/plain\x0d\x0a\x0d\x0a");
			$body = fastcgi_stdout('partial');
		}

		print $client $head;
		sleep(0.2);
		print $client $body;
		sleep(0.2);

		setsockopt($client, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0))
			if $end eq 'reset';
		close $client;
	}
}

sub fastcgi_stdout {
	my ($data) = @_;
	return pack('CCnnCx', 1, 6, 1, length($data), 0) . $data;
}

###############################################################################
