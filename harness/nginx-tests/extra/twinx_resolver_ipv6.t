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

plan(skip_all => 'no ::1') unless IO::Socket::IP->new(
	LocalHost => '::1',
	Type => SOCK_DGRAM,
	Proto => 'udp'
);

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(5);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver_timeout 7s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/v6/(.*)$ {
            resolver [::1]:%%PORT_8981_UDP%% ipv6=off;
            proxy_pass http://$1:%%PORT_8082%%;
        }

        location ~ ^/both/(.*)$ {
            resolver 127.0.0.1:%%PORT_8982_UDP%% [::1]:%%PORT_8981_UDP%% ipv6=off;
            proxy_pass http://$1:%%PORT_8082%%;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

END

$t->run_daemon(\&dns_daemon, '::1', port(8981), $t);
$t->run_daemon(\&dns_daemon, '127.0.0.1', port(8982), $t);
$t->run();
$t->waitforfile($t->testdir() . '/' . port($_)) for 8981, 8982;

like(http_get('/v6/a.example.com'), qr/SEE-THIS$/, 'IPv6 name server');

my $start = time();
like(http_get("/both/$_.example.com"), qr/SEE-THIS$/, "both, name $_") for 1, 2;
cmp_ok(time() - $start, '<', 4, 'both at once');

is(-s $t->testdir() . '/' . port(8981), 2, 'queries to the IPv6 name server');

sub dns_daemon {
	my ($host, $port, $t) = @_;

	my $s = IO::Socket::IP->new(
		LocalHost => $host,
		LocalPort => $port,
		Type => SOCK_DGRAM,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $@\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	$fh->autoflush(1);

	while (1) {
		my $peer = $s->recv(my $data, 65536);
		next unless $peer;

		print $fh '.';
		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, 1, 0, 0)
			. substr($data, 12)
			. pack('n3Nn', 0xc00c, 1, 1, 60, 4) . "\x7f\0\0\1", 0, $peer);
	}
}
