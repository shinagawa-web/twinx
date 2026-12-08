#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/udp') unless -r '/proc/net/udp';
plan(skip_all => 'no ss') unless `ss -V 2>&1` =~ /iproute/;

my $t = Test::Nginx->new()->has(qw/stream stream_return mail imap/)->plan(8);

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
        return       "ok\n";
    }
}

mail {
    auth_http    127.0.0.1:8085/auth;

    server {
        listen       127.0.0.1:8084 backlog=41 rcvbuf=64k sndbuf=32k;
        protocol     imap;
    }
}

END

$t->run();

select undef, undef, undef, 0.5;

sub ss {
	my ($opts, $port) = @_;
	my @lines = grep { /127\.0\.0\.1:$port\s/ } split /\n(?=\S)/, `ss -n $opts 2>/dev/null`;
	return @lines;
}

my ($l) = ss('-ltm', port(8080));
like($l // '', qr/^LISTEN\s+\d+\s+37\s/, 'stream backlog');
like($l // '', qr/\brb131072\b.*\btb65536\b/s, 'stream rcvbuf sndbuf');

($l) = ss('-lum', port(8081));
like($l // '', qr/\brb131072\b.*\btb65536\b/s, 'stream udp rcvbuf sndbuf');

($l) = ss('-ltm', port(8084));
like($l // '', qr/^LISTEN\s+\d+\s+41\s/, 'mail backlog');
like($l // '', qr/\brb131072\b.*\btb65536\b/s, 'mail rcvbuf sndbuf');

is(scalar(udp(port(8082))), 2, 'stream udp reuseport, a socket per worker');
is(scalar(udp(port(8083))), 1, 'stream udp, one socket');

my $s = IO::Socket::INET->new(Proto => 'udp', PeerAddr => '127.0.0.1:' . port(8082));
$s->send("x");
my $r = '';
eval {
	local $SIG{ALRM} = sub { die "timeout\n" };
	alarm(5);
	$s->recv($r, 64);
	alarm(0);
};
alarm(0);
is($r, "ok\n", 'stream udp reuseport answer');

sub udp {
	my ($port) = @_;
	my $suffix = sprintf(':%04X', $port);
	open my $f, '<', '/proc/net/udp' or return;
	my @inodes;
	while (<$f>) {
		my @f = split;
		push @inodes, $f[9] if @f > 9 && substr($f[1], -5) eq $suffix;
	}
	return @inodes;
}
