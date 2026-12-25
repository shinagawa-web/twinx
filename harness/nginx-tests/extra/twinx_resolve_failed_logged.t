#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http upstream_zone stream stream_upstream_zone/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;
    resolver_timeout 1s;

    upstream u {
        zone u 128k;
        server nx.http.test:80 resolve;
        server silent.http.test:80 resolve;
        server nx.service.http.test service=http resolve;
        server target.http.test service=_x._tcp resolve;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off;
    resolver_timeout 1s;

    upstream u {
        zone s 128k;
        server nx.stream.test:80 resolve;
        server silent.stream.test:80 resolve;
        server nx.service.stream.test service=http resolve;
        server target.stream.test service=_x._tcp resolve;
    }

    server {
        listen      127.0.0.1:8081;
        proxy_pass  u;
    }
}

END

$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->run();

for my $m (qw/http stream/) {
	is(logged($t, "nx.$m.test could not be resolved (3: Host not found)"),
		1, "$m name that does not exist");
	is(logged($t, "service http of nx.service.$m.test could not be resolved"
		. ' (3: Host not found)'), 1, "$m service that does not exist");
	is(logged($t, "nx.target.test could not be resolved (3: Host not found)"
		. " while resolving service _x._tcp of target.$m.test"),
		1, "$m target that does not exist");
	is(logged($t, "silent.$m.test could not be resolved"
		. ' (110: Operation timed out)'), 1, "$m name without an answer");
}

sub logged {
	my ($t, $text) = @_;

	for (1 .. 50) {
		my @lines = $t->read_file('error.log')
			=~ /\[error\] \d+#\d+: \Q$text\E$/mg;
		return scalar @lines if @lines;
		select undef, undef, undef, 0.1;
	}

	return 0;
}

sub dns_daemon {
	my ($port, $t) = @_;

	my $s = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $!\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	while (1) {
		my $peer = $s->recv(my $data, 65536);
		next unless $peer;
		next if $data =~ /\x06silent/;

		my $srv = $data =~ /\x02_x\x04_tcp\x06target/;
		my $answer = $srv ? pack('n3Nn n3', 0xc00c, 33, 1, 60, 22, 1, 1, 80)
			. "\x02nx\x06target\x04test\0" : '';

		$s->send(substr($data, 0, 2)
			. pack('n5', $srv ? 0x8180 : 0x8183, 1, $srv ? 1 : 0, 0, 0)
			. substr($data, 12) . $answer, 0, $peer);
	}
}
