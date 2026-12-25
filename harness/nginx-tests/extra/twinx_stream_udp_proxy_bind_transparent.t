#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use IO::Socket::IP;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'must be root') if $> != 0;

my $t = Test::Nginx->new()->has(qw/stream udp/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
user root wheel;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    proxy_timeout  1s;

    server {
        listen      127.0.0.1:%%PORT_8980_UDP%% udp;
        proxy_pass  127.0.0.1:%%PORT_8985_UDP%%;
        proxy_bind  192.0.2.1 transparent;
    }

    server {
        listen      127.0.0.1:%%PORT_8981_UDP%% udp;
        proxy_pass  127.0.0.1:%%PORT_8985_UDP%%;
        proxy_bind  192.0.2.1:7000 transparent;
    }

    server {
        listen      127.0.0.1:%%PORT_8982_UDP%% udp;
        proxy_pass  [::1]:%%PORT_8985_UDP%%;
        proxy_bind  [2001:db8::1]:7000 transparent;
    }
}

END

my $port = port(8985, udp => 1);
my $upstream = IO::Socket::INET->new(
	Proto => 'udp',
	LocalAddr => "127.0.0.1:$port"
)
	or die "Can't create upstream socket: $!\n";
my $upstream6 = IO::Socket::IP->new(
	Proto => 'udp',
	LocalHost => '::1',
	LocalPort => $port
);

$t->run();

like(from(8980, $upstream), qr/^192\.0\.2\.1:\d+$/, 'address');
is(from(8981, $upstream), '192.0.2.1:7000', 'address and port');
is(from(8981, $upstream), '192.0.2.1:7000', 'port in use');

SKIP: {
skip 'no IPv6', 1 unless $upstream6;

is(from(8982, $upstream6), '2001:db8::1:7000', 'IPv6');
}

sub from {
	my ($port, $upstream) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => '127.0.0.1:' . port($port, udp => 1)
	)
		or die "Can't create socket: $!\n";
	$s->send('data');
	return 'nothing' unless IO::Select->new($upstream)->can_read(2);
	$upstream->recv(my $data, 65536);
	return $upstream->peerhost() . ':' . $upstream->peerport();
}
