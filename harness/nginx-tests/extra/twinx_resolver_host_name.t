#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy upstream_zone stream stream_map stream_return mail smtp/)
	->plan(5);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/;
    resolver   localhost:%%PORT_8982_UDP%%;

    server {
        listen    127.0.0.1:8025;
        protocol  smtp;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver localhost:%%PORT_8982_UDP%% ipv6=off;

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

    upstream u {
        zone      u 1m;
        resolver  localhost:%%PORT_8982_UDP%% ipv6=off;
        server    upstream.example.com:%%PORT_8082%% resolve;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/name/(.*)$ {
            resolver localhost:%%PORT_8982_UDP%% ipv6=off;
            proxy_pass http://$1:%%PORT_8082%%;
        }

        location /upstream {
            proxy_pass http://u;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 "SEEN";
        }
    }
}

END

$t->write_file('port.conf', conf('localhost'));
$t->write_file('unknown.conf', conf('nosuch.invalid'));

$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->run();

like(http_get('/name/http.example.com'), qr/SEEN/, 'http');
like(http_get('/', PeerAddr => '127.0.0.1:' . port(8083)), qr/SEEN/, 'stream');

my $r = '';
for (1 .. 50) {
	$r = http_get('/upstream') || '';
	last if $r =~ /SEEN/;
	select undef, undef, undef, 0.1;
}
like($r, qr/SEEN/, 'upstream');

like(tested($t, 'port.conf'), qr/test is successful/, 'default port');
like(tested($t, 'unknown.conf'),
	qr/host not found in resolver "nosuch.invalid" in \S+unknown.conf:3/,
	'unknown name');

sub conf {
	my ($name) = @_;
	return "events { }\nhttp {\nresolver $name;\n}\n";
}

sub tested {
	my ($t, $conf) = @_;
	my $d = $t->testdir();
	return `$Test::Nginx::NGINX -t -p $d/ -c $conf -e test.log -g 'pid test.pid;' 2>&1`;
}

sub dns_daemon {
	my ($port, $t) = @_;

	my @s = grep { defined } map {
		IO::Socket::IP->new(
			LocalHost => $_,
			LocalPort => $port,
			Type => SOCK_DGRAM,
			Proto => 'udp'
		)
	} '127.0.0.1', '::1';
	die "Can't create listening socket: $@\n" unless @s;

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	my $sel = IO::Select->new(@s);
	while (my @ready = $sel->can_read()) {
		for my $s (@ready) {
			my $peer = $s->recv(my $data, 65536);
			next unless $peer;

			$s->send(substr($data, 0, 2)
				. pack('n5', 0x8180, 1, 1, 0, 0)
				. substr($data, 12)
				. pack('n3NnC4', 0xc00c, 1, 1, 3600, 4, 127, 0, 0, 1),
				0, $peer);
		}
	}
}
