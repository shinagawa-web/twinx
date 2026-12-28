#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy upstream_zone stream stream_upstream_zone/)->plan(6);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;

    log_format pid $pid;

    upstream u {
        zone u 128k;
        server one.example.com:%%PORT_8081%% resolve max_conns=1 max_fails=0;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
        access_log   %%TESTDIR%%/http.log pid;

        location / {
            proxy_pass http://u;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;

    log_format pid $pid;

    upstream s {
        zone s 128k;
        server one.example.com:%%PORT_8082%% resolve max_conns=1 max_fails=0;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  s;
        access_log  %%TESTDIR%%/stream.log pid;
    }
}

END

$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->waitforfile($t->testdir() . '/' . port(8982));

my $http = backend(port(8081));
my $stream = backend(port(8082));

$t->run();

select undef, undef, undef, 1;

check($t, 'http', port(8080), $http, "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
check($t, 'stream', port(8083), $stream, '');

sub check {
	my ($t, $name, $port, $server, $request) = @_;
	my ($reached, $first, @backends) = (0);

	my $end = time() + 10;
	while (!$reached && time() < $end) {
		$first = client($port, $request);
		$reached += taken($server, \@backends, 0.5);
	}
	is($reached, 1, "$name server reached");

	my $before = () = $t->read_file("$name.log") =~ /\n/g;
	my ($more, $workers, @clients) = (0, 0);

	$end = time() + 10;
	while (!$more && $workers < 2 && time() < $end) {
		my @burst = map { client($port, $request) } 1 .. 20;
		push @clients, @burst;
		$more += taken($server, \@backends, 0.5);
		my @pids = split /\n/, $t->read_file("$name.log");
		my %seen = map { $_ => 1 } @pids[$before .. $#pids];
		$workers = keys %seen;
	}
	is($workers, 2, "$name both workers met");
	is($more, 0, "$name limit shared by the workers");
}

sub client {
	my ($port, $request) = @_;
	my $s = IO::Socket::IP->new(
		PeerHost => '127.0.0.1',
		PeerPort => $port,
		Proto => 'tcp'
	)
		or die "Can't connect: $@\n";
	syswrite($s, $request) if length $request;
	return $s;
}

sub taken {
	my ($server, $kept, $wait) = @_;
	my $count = 0;
	while (IO::Select->new($server)->can_read($wait)) {
		push @$kept, scalar $server->accept();
		$count++;
	}
	return $count;
}

sub backend {
	my ($port) = @_;
	return IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Proto => 'tcp',
		Listen => 64,
		ReuseAddr => 1
	)
		|| die "Can't create listening socket: $@\n";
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
		my $type = unpack('n', substr($data, -4, 2));
		my $answers = $type == 1 ? 1 : 0;
		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, $answers, 0, 0)
			. substr($data, 12)
			. ($answers ? pack('n3Nn C4', 0xc00c, 1, 1, 60, 4, 127, 0, 0, 1) : ''),
			0, $peer);
	}
}
