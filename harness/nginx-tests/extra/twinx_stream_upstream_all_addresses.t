#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_upstream_hash/)
	->has(qw/stream_upstream_least_conn stream_upstream_random/)->plan(7);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    upstream u { server multi.test:%%PORT_8090%%; }
    upstream weight {
        server multi.test:%%PORT_8090%% weight=2;
        server 127.0.0.4:%%PORT_8090%%;
    }
    upstream chash {
        hash $server_port consistent;
        server multi.test:%%PORT_8090%%;
    }
    upstream d { server multi.test:%%PORT_8091%%; }
    upstream least { least_conn; server multi.test:%%PORT_8091%%; }
    upstream hash { hash $remote_port; server multi.test:%%PORT_8091%%; }
    upstream random { random; server multi.test:%%PORT_8091%%; }

    server { listen 127.0.0.1:8080; proxy_pass u; }
    server { listen 127.0.0.1:8081; proxy_pass weight; }
    server { listen 127.0.0.1:8082; proxy_pass chash; }
    server { listen 127.0.0.1:8083; proxy_pass d; }
    server { listen 127.0.0.1:8084; proxy_pass least; }
    server { listen 127.0.0.1:8085; proxy_pass hash; }
    server { listen 127.0.0.1:8086; proxy_pass random; }

    server {
        listen       127.0.0.1:%%PORT_8090%%;
        listen       127.0.0.2:%%PORT_8090%%;
        listen       127.0.0.3:%%PORT_8090%%;
        listen       127.0.0.4:%%PORT_8090%%;
        listen       127.0.0.2:%%PORT_8091%%;
        listen       127.0.0.3:%%PORT_8091%%;
        return       "B$server_addr";
    }
}

EOF

$t->run();

my $all = 'B127.0.0.1 x2 B127.0.0.2 x2 B127.0.0.3 x2';

is(tally(8080), $all, 'round robin');
is(tally(8081, 7), "$all B127.0.0.4 x1", 'round robin, weight of the line');
is(tally(8082), $all, 'consistent hash');

unlike(tally(8083), qr/none/, 'round robin, first address not listening');
unlike(tally(8084), qr/none/, 'least_conn, first address not listening');
unlike(tally(8085), qr/none/, 'hash, first address not listening');
unlike(tally(8086), qr/none/, 'random, first address not listening');

sub tally {
	my ($port, $count) = @_;
	my %n;
	for (1 .. $count // 6) {
		my $r = stream('127.0.0.1:' . port($port))->read() // '';
		$n{$r =~ /(B127\.0\.0\.\d)/ ? $1 : 'none'}++;
	}
	return join ' ', map { "$_ x$n{$_}" } sort keys %n;
}
