#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;
use Socket qw/ PF_INET SOCK_STREAM SOCK_DGRAM pack_sockaddr_in inet_aton /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/udp') unless -r '/proc/net/udp';

my $t = Test::Nginx->new()->has(qw/stream stream_return mail imap/)->plan(18);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8080 backlog=37 rcvbuf=64k sndbuf=32k;
        listen       127.0.0.1:8081 udp rcvbuf=64k sndbuf=32k;
        listen       127.0.0.1:8082 udp reuseport;
        listen       127.0.0.1:8083 udp;
        listen       127.0.0.1:8086 fastopen=16;
        listen       127.0.0.1:8087;
        listen       [::]:%%PORT_8088%% ipv6only=off;
        listen       [::]:%%PORT_8089%%;
        listen       [::]:%%PORT_8090%% udp ipv6only=off;
        listen       [::]:%%PORT_8091%% udp;
        return       "$server_addr\n";
    }
}

mail {
    auth_http    127.0.0.1:8085/auth;

    server {
        listen       127.0.0.1:8084 backlog=41 rcvbuf=64k sndbuf=32k;
        listen       127.0.0.1:8092 fastopen=16;
        listen       [::]:%%PORT_8093%% ipv6only=off;
        protocol     imap;
    }
}

END

$t->run();

select undef, undef, undef, 0.5;

my %tcp = diag(6);
my %udp = diag(17);

is($tcp{port(8080)}[0]{backlog}, 37, 'stream backlog');
is(bufs($tcp{port(8080)}[0]), '131072 65536', 'stream rcvbuf sndbuf');
is($tcp{port(8087)}[0]{backlog}, 511, 'stream default backlog');
is(bufs($udp{port(8081)}[0]), '131072 65536', 'stream udp rcvbuf sndbuf');
is($tcp{port(8084)}[0]{backlog}, 41, 'mail backlog');
is(bufs($tcp{port(8084)}[0]), '131072 65536', 'mail rcvbuf sndbuf');

is(scalar(@{$udp{port(8082)} // []}), 2, 'stream udp reuseport, a socket per worker');
is(scalar(@{$udp{port(8083)} // []}), 1, 'stream udp, one socket');
is(udp_get('127.0.0.1', 8082), "127.0.0.1\n", 'stream udp reuseport answer');

is(tcp_get('127.0.0.1', 8088), "::ffff:127.0.0.1\n", 'stream ipv6only=off, IPv4 client');
is(tcp_get('127.0.0.1', 8089), 'refused', 'stream ipv6only default, IPv4 client');
is(udp_get('127.0.0.1', 8090), "::ffff:127.0.0.1\n", 'stream udp ipv6only=off, IPv4 client');
is(udp_get('127.0.0.1', 8091), '', 'stream udp ipv6only default, IPv4 client');
like(tcp_get('127.0.0.1', 8093), qr/^\* OK/, 'mail ipv6only=off, IPv4 client');

SKIP: {
my $tfo = 0;
if (open(my $fh, '<', '/proc/sys/net/ipv4/tcp_fastopen')) { $tfo = <$fh>; }
skip 'tcp_fastopen not enabled for client and server', 4
	unless defined $tfo && (int($tfo) & 3) == 3;

is(fastopen(8087, "x"), 0, 'stream no fastopen by default');
ok(fastopen(8086, "x") > 0, 'stream fastopen');
is(fastopen(8084, "a LOGOUT\r\n"), 0, 'mail no fastopen by default');
ok(fastopen(8092, "a LOGOUT\r\n") > 0, 'mail fastopen');

}

sub bufs {
	my ($s) = @_;
	return 'none' unless $s;
	return "$s->{rcvbuf} $s->{sndbuf}";
}

sub diag {
	my ($proto) = @_;
	my %found;
	for my $family (2, 10) {
		socket(my $nl, 16, SOCK_DGRAM, 4) or return;
		my $req = pack('CCCCL', $family, $proto, 1 << 6, 0, 0xffffffff)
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
				my ($rq, $wq) = unpack('LL', substr($body, 56, 8));
				my %s = (backlog => $wq);
				my $attrs = substr($body, 72);
				while (length($attrs) >= 4) {
					my ($alen, $atype) = unpack('SS', $attrs);
					last if $alen < 4;
					if ($atype == 7) {
						my @m = unpack('L*', substr($attrs, 4, $alen - 4));
						@s{qw/rcvbuf sndbuf/} = @m[1, 3];
					}
					$attrs = substr($attrs, ($alen + 3) & ~3);
				}
				push @{$found{$sport}}, \%s;
			}
		}
		close $nl;
	}
	return %found;
}

sub tcp_get {
	my ($host, $port) = @_;
	my $s = IO::Socket::IP->new(Proto => 'tcp', PeerHost => $host,
		PeerPort => port($port)) or return 'refused';
	my $r = '';
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(3);
		$s->sysread($r, 4096);
		alarm(0);
	};
	alarm(0);
	return $r;
}

sub udp_get {
	my ($host, $port) = @_;
	my $s = IO::Socket::IP->new(Proto => 'udp', PeerHost => $host,
		PeerPort => port($port)) or return 'no socket';
	$s->send("x");
	my $r = '';
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(2);
		$s->recv($r, 4096);
		alarm(0);
	};
	alarm(0);
	return $r;
}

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

sub fastopen {
	my ($port, $data) = @_;
	my $before = passive();
	my $to = pack_sockaddr_in(port($port), inet_aton('127.0.0.1'));
	for (1 .. 2) {
		socket(my $s, PF_INET, SOCK_STREAM, 0) or return -1;
		defined send($s, $data, 0x20000000, $to) or return -1;
		local $SIG{ALRM} = sub { die "timeout\n" };
		eval {
			alarm(3);
			while (sysread($s, my $buf, 4096)) {}
			alarm(0);
		};
		alarm(0);
		close $s;
	}
	return passive() - $before;
}
