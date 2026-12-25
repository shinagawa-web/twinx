#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream udp/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    proxy_timeout 10s;

    server {
        listen            127.0.0.1:%%PORT_8980_UDP%% udp;
        proxy_pass        127.0.0.1:%%PORT_8982_UDP%%;
        proxy_upload_rate 1000;
    }

    server {
        listen            127.0.0.1:%%PORT_8981_UDP%% udp;
        proxy_pass        127.0.0.1:%%PORT_8982_UDP%%;
    }
}

END

my $upstream = IO::Socket::INET->new(
	LocalAddr => '127.0.0.1',
	LocalPort => port(8982),
	Proto => 'udp'
)
	or die "Can't create upstream socket: $!\n";

$t->run();

my $s = client(port(8980));

$s->send('a' x 2000);
is(received($upstream, 0.5), 'a', 'first datagram');

$s->send($_ x 10) for 'b' .. 'f';
is(received($upstream, 3.5), '', 'datagrams of the pause');

$s->send('g' x 10);
is(received($upstream, 1), 'g', 'datagram after the pause');

$s = client(port(8981));
$s->send(chr(48 + $_) x 1000) for 0 .. 49;
is(received($upstream, 1), join('', map { chr(48 + $_) } 0 .. 49),
	'datagrams in a row without a rate');

sub client {
	my ($port) = @_;
	return IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => "127.0.0.1:$port"
	)
		or die "Can't create socket: $!\n";
}

sub received {
	my ($socket, $timeout) = @_;
	my $got = '';
	while (IO::Select->new($socket)->can_read($timeout)) {
		$socket->recv(my $data, 65536);
		$got .= substr($data, 0, 1);
	}
	return $got;
}
