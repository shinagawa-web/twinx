#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::INET;
use IO::Socket::UNIX;
use Socket qw/ SOCK_DGRAM /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_map udp unix/)->plan(9);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  l  "$status $bytes_received $upstream_bytes_sent $upstream_addr";

    map $server_port $path {
        default  unix:%%TESTDIR%%/up.sock;
    }

    upstream u {
        server  unix:%%TESTDIR%%/none.sock;
        server  unix:%%TESTDIR%%/up.sock backup;
    }

    proxy_timeout  500ms;

    server {
        listen      127.0.0.1:%%PORT_8980_UDP%% udp;
        proxy_pass  unix:%%TESTDIR%%/up.sock;
        access_log  %%TESTDIR%%/path.log l;
    }

    server {
        listen      127.0.0.1:%%PORT_8981_UDP%% udp;
        proxy_pass  u;
        access_log  %%TESTDIR%%/group.log l;
    }

    server {
        listen      127.0.0.1:%%PORT_8982_UDP%% udp;
        proxy_pass  $path;
    }

    server {
        listen      127.0.0.1:%%PORT_8983_UDP%% udp;
        proxy_pass  unix:%%TESTDIR%%/up.sock;
        proxy_bind  127.0.0.1;
        access_log  %%TESTDIR%%/bind.log l;
    }
}

EOC

my $d = $t->testdir();
my $up = IO::Socket::UNIX->new(Type => SOCK_DGRAM, Local => "$d/up.sock")
	or die "Can't create upstream socket: $!\n";
chmod 0777, "$d/up.sock";

$t->run();

my $s = client(8980);
is(relay($s, $up, 'one'), 'one from ', 'first datagram, no name to answer to');
is(relay($s, $up, 'two'), 'two from ', 'second datagram');

$s = client(8981);
is(relay($s, $up, 'group'), 'group from ', 'next server of an upstream');
is(relay($s, $up, 'again'), 'again from ', 'second datagram to an upstream');

is(relay(client(8982), $up, 'var'), 'var from ', 'path in a variable');
is(relay(client(8983), $up, 'bind'), 'nothing', 'proxy_bind of an address');

select undef, undef, undef, 1;

$t->stop();

is($t->read_file('path.log'), "200 6 6 unix:$d/up.sock\n", 'log');
is($t->read_file('group.log'),
	"200 10 0, 10 unix:$d/none.sock, unix:$d/up.sock\n", 'log of an upstream');
like($t->read_file('bind.log'), qr/^50\d 4 0 /, 'log with proxy_bind');

sub client {
	my ($port) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => '127.0.0.1:' . port($port, udp => 1)
	)
		or die "Can't create socket: $!\n";
	return $s;
}

sub relay {
	my ($client, $upstream, $text) = @_;
	$client->send($text);
	return 'nothing' unless IO::Select->new($upstream)->can_read(1);
	my $from = $upstream->recv(my $data, 65536);
	return "$data from " . substr($from // '', 2);
}
