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

my $t = Test::Nginx->new()->has(qw/http proxy upstream_zone/)->plan(2);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off valid=1s;
    resolver_timeout 20s;

    upstream u {
        zone u 128k;
        server silent.example.com:%%PORT_8082%% resolve;
        server answers.example.com:%%PORT_8082%% resolve;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://u;
        }
    }

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.2:8082;
        server_name  localhost;

        location / {
            return 200 "from $server_addr;";
        }
    }
}

END

$t->write_file('last', '1');
$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->run();

ok(seen('127.0.0.1', 3), 'used while another name is silent');

$t->write_file('last', '2');

ok(seen('127.0.0.2', 6), 'changed while another name is silent');

sub seen {
	my ($addr, $seconds) = @_;
	my $end = time() + $seconds;
	while (time() < $end) {
		return 1 if http_get('/') =~ /from \Q$addr\E;/;
		select undef, undef, undef, 0.1;
	}
	return 0;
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
		next if unpack('x12 C/a', $data) eq 'silent';

		my $last = $t->read_file('last') || 1;

		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, 1, 0, 0)
			. substr($data, 12)
			. pack('n3Nn C4', 0xc00c, 1, 1, 1, 4, 127, 0, 0, $last),
			0, $peer);
	}
}
