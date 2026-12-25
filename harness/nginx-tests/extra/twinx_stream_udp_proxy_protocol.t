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

my $t = Test::Nginx->new()->has(qw/stream udp/)->plan(11);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  sent  "$bytes_received:$upstream_bytes_sent";

    upstream next {
        server 255.255.255.255:%%PORT_8985_UDP%%;
        server 127.0.0.1:%%PORT_8985_UDP%% backup;
    }

    proxy_protocol  on;
    proxy_timeout   500ms;

    server {
        listen          127.0.0.1:%%PORT_8980_UDP%% udp;
        proxy_pass      127.0.0.1:%%PORT_8985_UDP%%;
        access_log      %%TESTDIR%%/one.log sent;
    }

    server {
        listen          127.0.0.1:%%PORT_8981_UDP%% udp;
        proxy_pass      127.0.0.1:%%PORT_8985_UDP%%;
        proxy_requests  2;
        proxy_responses 0;
        access_log      %%TESTDIR%%/requests.log sent;
    }

    server {
        listen          127.0.0.1:%%PORT_8982_UDP%% udp;
        proxy_pass      next;
        access_log      %%TESTDIR%%/next.log sent;
    }

    server {
        listen          %%PORT_8983_UDP%% udp;
        proxy_pass      127.0.0.1:%%PORT_8985_UDP%%;
    }
}

END

my $upstream = IO::Socket::INET->new(
	Proto => 'udp',
	LocalAddr => '127.0.0.1:' . port(8985, udp => 1)
)
	or die "Can't create upstream socket: $!\n";

$t->run();

my ($s, $head) = client(8980);
is(relay($s, $upstream, 'one'), $head . 'one', 'header and first datagram');
is(relay($s, $upstream, 'two'), 'two', 'second datagram');
my $one = '6:' . (length($head) + 6);

($s, $head) = client(8981);
is(relay($s, $upstream, 'a'), $head . 'a', 'proxy_requests first');
is(relay($s, $upstream, 'b'), 'b', 'proxy_requests second');
is(relay($s, $upstream, 'c'), $head . 'c', 'proxy_requests next session');
is(relay($s, $upstream, ''), '', 'empty datagram');
my $requests = '2:' . (length($head) + 2);
my $rest = '1:' . (length($head) + 1);

($s, $head) = client(8982);
is(relay($s, $upstream, 'next'), $head . 'next', 'next upstream');
my $next = '4:0, ' . (length($head) + 4);

($s, $head) = client(8983);
is(relay($s, $upstream, 'any'), $head . 'any', 'wildcard listen');

select undef, undef, undef, 1;

$t->stop();

is($t->read_file('one.log'), "$one\n", 'bytes sent');
is($t->read_file('requests.log'), "$requests\n$rest\n",
	'bytes sent with proxy_requests');
is($t->read_file('next.log'), "$next\n", 'bytes sent to next upstream');

sub client {
	my ($port) = @_;
	$port = port($port, udp => 1);
	my $s = IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => "127.0.0.1:$port"
	)
		or die "Can't create socket: $!\n";
	return ($s, 'PROXY TCP4 127.0.0.1 127.0.0.1 ' . $s->sockport()
		. " $port\r\n");
}

sub relay {
	my ($client, $upstream, $text) = @_;
	$client->send($text);
	return 'nothing' unless IO::Select->new($upstream)->can_read(2);
	$upstream->recv(my $data, 65536);
	return $data;
}
