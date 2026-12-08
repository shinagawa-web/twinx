#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_LINGER /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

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

my @started = map { http(<<EOF, start => 1) } @cases;
GET $_->[0] HTTP/1.1
Host: localhost
Connection: close

EOF

for my $i (0 .. $#cases) {
	my ($uri, undef, $cut) = @{$cases[$i]};
	my $r = http_end($started[$i]);

	my $chunked = $r =~ /^HTTP\/1.1 200 .*Transfer-Encoding: chunked\x0d\x0a/s;
	my $ended = $r =~ /\x0d\x0a7\x0d\x0apartial\x0d\x0a0\x0d\x0a\x0d\x0a\z/;
	my $last = $r =~ /\x0d\x0a0\x0d\x0a\x0d\x0a\z/;

	if ($cut) {
		ok($chunked && !$last, "$uri cut off");
	} else {
		ok($chunked && $ended, "$uri ended");
	}
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';

	while (length($buf) < $n) {
		my $got = $s->sysread($buf, $n - length($buf), length($buf));
		return undef unless $got;
	}

	return $buf;
}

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
