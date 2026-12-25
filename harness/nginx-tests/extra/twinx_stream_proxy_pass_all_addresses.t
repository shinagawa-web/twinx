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

my $t = Test::Nginx->new()->has(qw/stream stream_return/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server { listen 127.0.0.1:8080; proxy_pass multi.test:%%PORT_8090%%; }
    server { listen 127.0.0.1:8081; proxy_pass multi.test:%%PORT_8091%%; }
    server { listen 127.0.0.1:8082; proxy_pass multi.test:%%PORT_8092%%; }
    server { listen 127.0.0.1:8083; proxy_pass MULTI.test:%%PORT_8092%%; }

    server {
        listen       127.0.0.1:%%PORT_8090%%;
        listen       127.0.0.2:%%PORT_8090%%;
        listen       127.0.0.3:%%PORT_8090%%;
        listen       127.0.0.2:%%PORT_8091%%;
        listen       127.0.0.3:%%PORT_8091%%;
        listen       127.0.0.1:%%PORT_8092%%;
        listen       127.0.0.2:%%PORT_8092%%;
        listen       127.0.0.3:%%PORT_8092%%;
        return       "B$server_addr";
    }
}

EOF

$t->run();

is(tally((8080) x 6), 'B127.0.0.1 x2 B127.0.0.2 x2 B127.0.0.3 x2',
	'round robin');

my $dead = tally((8081) x 6);
unlike($dead, qr/none/, 'first address not listening');
like($dead, qr/^B127.0.0.2 x\d B127.0.0.3 x\d$/, 'both other addresses');

is(tally(8082, 8083, 8082), 'B127.0.0.1 x1 B127.0.0.2 x1 B127.0.0.3 x1',
	'servers with the same name share the round robin');

sub tally {
	my %n;
	for my $port (@_) {
		my $r = stream('127.0.0.1:' . port($port))->read() // '';
		$n{$r =~ /(B127\.0\.0\.\d)/ ? $1 : 'none'}++;
	}
	return join ' ', map { "$_ x$n{$_}" } sort keys %n;
}
