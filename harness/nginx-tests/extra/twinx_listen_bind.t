#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/http/)->plan(10);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 8080;
        listen 8081;
        listen 8082;
        listen 8083;
        return 200 "wildcard";
    }

    server {
        listen 127.0.0.1:8080;
        return 200 "specific";
    }

    server {
        listen 127.0.0.1:8081 bind;
        return 200 "specific";
    }

    server {
        listen 127.0.0.1:8082 backlog=64;
        return 200 "specific";
    }

    server {
        listen 192.0.2.1:8083;
        return 200 "absent";
    }

    server {
        listen 127.0.0.1:8084;
        listen 127.0.0.2:8084;
        return 200 "specific";
    }
}

END

$t->run();

my %found = sockets();

is(scalar @{$found{8080} || []}, 1, 'no bind: one socket on the wildcard');
is(body('127.0.0.1', 8080), 'specific', 'no bind: server by local address');
is(body('127.0.0.2', 8080), 'wildcard', 'no bind: other address to wildcard');

is(scalar @{$found{8081} || []}, 2, 'bind: socket of its own');
is(body('127.0.0.1', 8081), 'specific', 'bind: specific server');

is(scalar @{$found{8082} || []}, 2, 'backlog implies bind');
is(body('127.0.0.1', 8082), 'specific', 'backlog: specific server');

is(scalar @{$found{8083} || []}, 1, 'address not on the host: wildcard only');
is(body('127.0.0.1', 8083), 'wildcard', 'address not on the host: wildcard');

is(scalar @{$found{8084} || []}, 2, 'no wildcard: socket per address');

###############################################################################

sub body {
	my ($host, $port) = @_;
	my $s = IO::Socket::IP->new(Proto => 'tcp', PeerAddr => "$host:$port")
		or return 'refused';
	print $s "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
	local $/;
	my $r = <$s> // '';
	$r =~ s/^.*?\r\n\r\n//s;
	return $r;
}

sub sockets {
	my %found;
	for my $family (2, 10) {
		socket(my $nl, 16, SOCK_DGRAM, 4) or return;
		my $req = pack('CCCCL', $family, 6, 1 << 6, 0, 0xffffffff)
			. "\0" x 48;
		my $msg = pack('LSSLL', 16 + length($req), 20, 0x301, 1, 0) . $req;
		send($nl, $msg, 0) or return;
		my $done = 0;
		while (!$done) {
			my $buf;
			last unless defined recv($nl, $buf, 65536, 0);
			last unless length $buf;
			while (length($buf) >= 16) {
				my ($len, $type) = unpack('LS', $buf);
				last if $len < 16;
				my $body = substr($buf, 16, $len - 16);
				$buf = substr($buf, ($len + 3) & ~3);
				if ($type == 3 || $type == 2) { $done = 1; last; }
				next unless $type == 20 && length($body) >= 72;
				my ($sport) = unpack('n', substr($body, 4, 2));
				push @{$found{$sport}}, 1;
			}
		}
		close $nl;
	}
	return %found;
}

###############################################################################
