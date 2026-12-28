#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy upstream_zone upstream_keepalive/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off valid=1s;

    upstream u {
        zone u 128k;
        server name.example.com:%%PORT_8082%% resolve;
        keepalive 4;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://u;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }
    }

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.2:8082;
        server_name  localhost;

        location / {
            return 200 "from $server_addr on $connection;";
        }
    }
}

END

$t->write_file('last', '1');
$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->run();

my $first = seen('127.0.0.1', 5);
ok($first, 'connected');

$t->write_file('last', '1 2');

ok(seen('127.0.0.2', 6), 'address added');
is(seen('127.0.0.1', 3), $first, 'same connection after an address is added');

$t->write_file('last', '1');
gone('127.0.0.2', 6);

is(seen('127.0.0.1', 3), $first, 'same connection after an address is gone');

sub seen {
	my ($addr, $seconds) = @_;
	my $end = time() + $seconds;
	while (time() < $end) {
		return $1 if http_get('/') =~ /from \Q$addr\E on (\d+);/;
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub gone {
	my ($addr, $seconds) = @_;
	my ($end, $others) = (time() + $seconds, 0);
	while (time() < $end && $others < 4) {
		$others = http_get('/') =~ /from \Q$addr\E / ? 0 : $others + 1;
		select undef, undef, undef, 0.1;
	}
}

sub dns_daemon {
	my ($port, $t) = @_;

	my $s = IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Type => SOCK_DGRAM,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $@\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	while (1) {
		my $peer = $s->recv(my $data, 65536);
		next unless $peer;

		my @last = split ' ', $t->read_file('last') || 1;

		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, scalar @last, 0, 0)
			. substr($data, 12)
			. join('', map {
				pack('n3Nn C4', 0xc00c, 1, 1, 1, 4, 127, 0, 0, $_)
			} @last),
			0, $peer);
	}
}
