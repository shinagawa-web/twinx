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

my $t = Test::Nginx->new()->has(qw/http proxy rewrite stream stream_map/)
	->plan(2);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;

    map $server_port $name {
        default  stream.example.com;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  $name:%%PORT_8082%%;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/name/(.*)$ {
            resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;
            proxy_pass http://$1:%%PORT_8082%%;
        }
    }

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.2:8082;
        listen       127.0.0.3:8082;
        server_name  localhost;

        location / {
            return 200 "TO=$server_addr;";
        }
    }
}

END

$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->run();
$t->waitforfile($t->testdir() . '/' . port(8982));

my $all = '127.0.0.1 127.0.0.2 127.0.0.3';

is(used('/name/http.example.com', port(8080)), $all, 'http');
is(used('/', port(8083)), $all, 'stream');

sub used {
	my ($uri, $port) = @_;

	my %to;
	for (1 .. 60) {
		my $r = http_get($uri, PeerAddr => "127.0.0.1:$port") || '';
		$to{$r =~ /TO=([\d.]+);/ ? $1 : 'none'}++;
	}
	return join ' ', sort keys %to;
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

		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, 3, 0, 0)
			. substr($data, 12)
			. join('', map {
				pack('n3Nn', 0xc00c, 1, 1, 3600, 4)
				. "\x7f\0\0" . chr($_)
			} 1 .. 3), 0, $peer);
	}
}
