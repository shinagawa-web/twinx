#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: the socket options of the
# http listen directive, so_keepalive=, deferred and fastopen= (#1017), as an
# unprivileged client sees them. The server side of each connection is read
# from /proc/net/tcp: so_keepalive=30s:10s:3 puts the keepalive timer (2) with
# about 30 seconds left on an accepted connection; deferred keeps a connection
# that has sent nothing in SYN_RECV, as TCP_DEFER_ACCEPT holds it back; and
# fastopen= lets data come with the SYN, which TcpExt TCPFastOpenPassive in
# /proc/net/netstat counts, when the kernel allows TCP Fast Open both ways.
# A listen without the options is the control. The same file runs on nginx and
# on twinx; passing on nginx shows the expected values are right.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;
use Socket qw/ PF_INET SOCK_STREAM pack_sockaddr_in inet_aton CRLF /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/http/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 so_keepalive=30s:10s:3;
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8082 deferred;
        listen       127.0.0.1:8083 fastopen=16;
        server_name  localhost;

        location / {
            return 200 "ok\n";
        }
    }
}

END

$t->run();

###############################################################################

# the server side of a connection to the port from the client's port: the
# state, the timer and the time left on it in seconds, from /proc/net/tcp

sub server_side {
	my ($port, $client) = @_;
	open my $fh, '<', '/proc/net/tcp' or return;
	while (<$fh>) {
		my @f = split;
		next unless @f > 5 && $f[1] =~ /:([0-9A-F]{4})$/;
		next unless hex($1) == $port;
		next unless $f[2] =~ /:([0-9A-F]{4})$/ && hex($1) == $client;
		my ($tr, $when) = split /:/, $f[5];
		return (hex($f[3]), hex($tr), hex($when) / 100);
	}
	return;
}

sub connect_to {
	my ($port) = @_;
	return IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port));
}

sub request {
	my ($s) = @_;
	$s->syswrite("GET / HTTP/1.0" . CRLF . "Host: localhost" . CRLF . CRLF);
	my $r = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(5);
		while ($s->sysread(my $buf, 4096)) { $r .= $buf; }
		alarm(0);
	};
	alarm(0);
	return $r;
}

# so_keepalive=30s:10s:3: the keepalive timer, with no more than 30 seconds
# left, where the system's default is 7200 seconds; none on the control

my $s = connect_to(8080);
select undef, undef, undef, 0.2;
my ($st, $tr, $left) = server_side(port(8080), $s->sockport());
is($tr, 2, 'so_keepalive timer');
ok(defined $left && $left > 20 && $left <= 30, 'so_keepalive idle')
	or diag("left $left");
like(request($s), qr/^HTTP\/1\.1 200 .*ok$/s, 'so_keepalive request');

$s = connect_to(8081);
select undef, undef, undef, 0.2;
($st, $tr) = server_side(port(8081), $s->sockport());
is($tr, 0, 'no keepalive timer by default');

# deferred: a connection that has sent nothing stays in SYN_RECV (3) on the
# server side, where the control is ESTABLISHED (1); the request is answered

($st) = server_side(port(8081), $s->sockport());
is($st, 1, 'established by default');

$s = connect_to(8082);
select undef, undef, undef, 0.2;
($st) = server_side(port(8082), $s->sockport());
is($st, 3, 'deferred');
like(request($s), qr/^HTTP\/1\.1 200 .*ok$/s, 'deferred request');

# fastopen=16: a request in the SYN with a cookie from an earlier connection is
# taken as TCP Fast Open, which the control does not

SKIP: {
my $tfo = 0;
if (open(my $fh, '<', '/proc/sys/net/ipv4/tcp_fastopen')) { $tfo = <$fh>; }
skip 'tcp_fastopen not enabled for client and server', 2
	unless defined $tfo && (int($tfo) & 3) == 3;

is(fastopen(8081), 0, 'no fastopen by default');
ok(fastopen(8083) > 0, 'fastopen');

}

###############################################################################

sub passive {
	open my $fh, '<', '/proc/net/netstat' or return 0;
	my @names;
	while (<$fh>) {
		next unless s/^TcpExt:\s*//;
		my @f = split;
		if (!@names) { @names = @f; next; }
		my %v; @v{@names} = @f;
		return $v{TCPFastOpenPassive} // 0;
	}
	return 0;
}

# MSG_FASTOPEN sends the data with the SYN, after a first connection that
# fetches the cookie; returns how many connections the server took as TFO

sub fastopen {
	my ($port) = @_;
	my $before = passive();
	my $to = pack_sockaddr_in(port($port), inet_aton('127.0.0.1'));
	for (1 .. 2) {
		socket(my $s, PF_INET, SOCK_STREAM, 0) or return -1;
		my $req = "GET / HTTP/1.0" . CRLF . "Host: localhost" . CRLF . CRLF;
		defined send($s, $req, 0x20000000, $to) or return -1;
		local $SIG{ALRM} = sub { die "timeout\n" };
		eval {
			alarm(5);
			while (sysread($s, my $buf, 4096)) {}
			alarm(0);
		};
		alarm(0);
		close $s;
	}
	return passive() - $before;
}

###############################################################################
