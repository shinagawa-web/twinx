#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;
use Socket qw/ PF_INET SOCK_STREAM pack_sockaddr_in inet_aton /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_proxy mail imap/)->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8080 so_keepalive=30s:10s:3;
        proxy_pass   127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8081 deferred;
        listen       127.0.0.1:8082 multipath;
        return       "ok\n";
    }
}

mail {
    auth_http    127.0.0.1:8085/auth;

    server {
        listen       127.0.0.1:8083 so_keepalive=30s:10s:3;
        listen       127.0.0.1:8084 multipath;
        protocol     imap;
    }
}

END

$t->run();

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

sub read_all {
	my ($s, $once) = @_;
	my $r = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(5);
		while ($s->sysread(my $buf, 4096)) { $r .= $buf; last if $once; }
		alarm(0);
	};
	alarm(0);
	return $r;
}

my $s = connect_to(8080);
select undef, undef, undef, 0.2;
my ($st, $tr, $left) = server_side(port(8080), $s->sockport());
is($tr, 2, 'stream so_keepalive timer');
ok(defined $left && $left > 20 && $left <= 30, 'stream so_keepalive idle')
	or diag("left " . ($left // 'none'));
$s->syswrite("x");
is(read_all($s), "ok\n", 'stream so_keepalive answer');

$s = connect_to(8081);
select undef, undef, undef, 0.2;
($st) = server_side(port(8081), $s->sockport());
is($st, 3, 'stream deferred');
$s->syswrite("x");
is(read_all($s), "ok\n", 'stream deferred answer');

$s = connect_to(8083);
select undef, undef, undef, 0.2;
($st, $tr, $left) = server_side(port(8083), $s->sockport());
is($tr, 2, 'mail so_keepalive timer');
ok(defined $left && $left > 20 && $left <= 30, 'mail so_keepalive idle')
	or diag("left " . ($left // 'none'));
like(read_all($s, 1), qr/^\* OK/, 'mail so_keepalive greeting');

SKIP: {
my $enabled = 0;
if (open(my $fh, '<', '/proc/sys/net/mptcp/enabled')) { $enabled = <$fh>; }
skip 'mptcp not enabled', 4 unless int($enabled // 0) == 1;
skip 'no mptcp client', 4 unless socket(my $probe, PF_INET, SOCK_STREAM, 262);

my $before = syn_rx();
like(mptcp_read(8082), qr/^ok$/m, 'stream multipath answer');
is(syn_rx() - $before, 1, 'stream multipath listen socket');

$before = syn_rx();
like(mptcp_read(8084), qr/^\* OK/, 'mail multipath greeting');
is(syn_rx() - $before, 1, 'mail multipath listen socket');

}

sub syn_rx {
	open my $fh, '<', '/proc/net/netstat' or return 0;
	my @names;
	while (<$fh>) {
		next unless s/^MPTcpExt:\s*//;
		my @f = split;
		if (!@names) { @names = @f; next; }
		my %v; @v{@names} = @f;
		return $v{MPCapableSYNRX} // 0;
	}
	return 0;
}

sub mptcp_read {
	my ($port) = @_;
	socket(my $s, PF_INET, SOCK_STREAM, 262) or return '';
	connect($s, pack_sockaddr_in(port($port), inet_aton('127.0.0.1')))
		or return '';
	my $r = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(5);
		sysread($s, $r, 4096);
		alarm(0);
	};
	alarm(0);
	close $s;
	return $r;
}

