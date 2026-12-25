#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy upstream_zone stream/)
	->has(qw/stream_upstream_zone/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;

    upstream u {
        zone s 128k;
        server stream.example.com:%%PORT_8082%% resolve;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  u;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;

    upstream u {
        zone u 128k;
        server http.example.com:%%PORT_8082%% resolve;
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
        server_name  localhost;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

END

$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->run();

select undef, undef, undef, 3;

my %asked;
$asked{$_}++ for split /\n/, $t->read_file('asked.log');

few($asked{http}, 'http');
few($asked{stream}, 'stream');

like(http_get('/'), qr/SEE-THIS/, 'http answers');
like(http_get('/', PeerAddr => '127.0.0.1:' . port(8083)), qr/SEE-THIS/,
	'stream answers');

sub few {
	my ($n, $name) = @_;
	$n //= 0;
	ok($n >= 2 && $n <= 10, "$name lookups once a second")
		or diag("$n queries");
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

	open my $log, '>', $t->testdir() . '/asked.log';
	$log->autoflush(1);

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	while (1) {
		my $peer = $s->recv(my $data, 65536);
		next unless $peer;

		print $log unpack('x12 C/a', $data) . "\n";

		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, 1, 0, 0)
			. substr($data, 12)
			. pack('n3Nn C4', 0xc00c, 1, 1, 0, 4, 127, 0, 0, 1),
			0, $peer);
	}
}
