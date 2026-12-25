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

my $t = Test::Nginx->new()->has(qw/stream stream_upstream_zone udp/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    upstream silent {
        zone silent 64k;
        server 127.0.0.1:%%PORT_8983_UDP%%;
        server 127.0.0.1:%%PORT_8984_UDP%%;
    }

    server {
        listen        127.0.0.1:%%PORT_8980_UDP%% udp;
        proxy_pass    127.0.0.1:%%PORT_8982_UDP%%;
        proxy_timeout 20s;
    }

    server {
        listen          127.0.0.1:%%PORT_8981_UDP%% udp;
        proxy_pass      silent;
        proxy_timeout   500ms;
        proxy_responses 1;
    }
}

END

my $upstream = upstream(port(8982, udp => 1));
my $silent = upstream(port(8983, udp => 1));
my $other = upstream(port(8984, udp => 1));

$t->run();

my $s = client(port(8980, udp => 1));

is(trip($s, $upstream, 'one'), 're-one', 'answer');

close $upstream;

for my $text ('two', 'three') {
	$s->send($text);
	select undef, undef, undef, 0.3;
}

is(refused($t), 2, 'each refused recv logged');

$upstream = upstream(port(8982, udp => 1));

is(trip($s, $upstream, 'four'), 're-four', 'upstream is back');
is(trip($s, $upstream, 'five'), 're-five', 'next datagram');
is(refused($t), 2, 'nothing more logged');

client(port(8981, udp => 1))->send('a');
is(received($silent), 'a', 'silent peer');
select undef, undef, undef, 1;

client(port(8981, udp => 1))->send($_) for 'b', 'c';
is(received($other) . received($other), 'bc', 'silent peer failed');
is(received($silent), '', 'silent peer not used');

sub upstream {
	my ($port) = @_;
	return IO::Socket::INET->new(
		Proto => 'udp',
		LocalAddr => "127.0.0.1:$port"
	)
		or die "Can't create upstream socket: $!\n";
}

sub client {
	my ($port) = @_;
	return IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => "127.0.0.1:$port"
	)
		or die "Can't create socket: $!\n";
}

sub trip {
	my ($client, $server, $text) = @_;
	$client->send($text);
	my $got = received($server);
	$server->send("re-$got") if $got ne '';
	return received($client);
}

sub received {
	my ($socket) = @_;
	return '' unless IO::Select->new($socket)->can_read(1);
	$socket->recv(my $data, 65536);
	return $data;
}

sub refused {
	my ($t) = @_;
	my $log = $t->read_file('error.log');
	return scalar(() = $log =~ /recv\(\) failed \(111: Connection refused\) while proxying and reading from upstream/g);
}
