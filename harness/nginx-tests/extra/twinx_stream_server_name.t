#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream dgram /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http rewrite stream stream_limit_conn stream_map/)
	->has(qw/stream_return stream_set udp/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 served;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    limit_conn_zone  $server_name  zone=conn:1m;

    map $server_name $mapped {
        default      other;
        set.example  mapped;
    }

    log_format  name  $server_name;

    server {
        listen       127.0.0.1:8081;
        server_name  one.example;
        limit_conn   conn 1;
        proxy_pass   127.0.0.1:8080;
    }

    server {
        listen       127.0.0.1:8082;
        server_name  two.example;
        limit_conn   conn 1;
        proxy_pass   127.0.0.1:8080;
    }

    server {
        listen       127.0.0.1:8083;
        server_name  set.example;
        set          $x $server_name;
        set          $y $mapped;
        return       $x:$y;
    }

    server {
        listen       127.0.0.1:%%PORT_8984_UDP%% udp;
        server_name  udp.example;
        return       $server_name;
        access_log   %%TESTDIR%%/udp.log name;
    }
}

EOF

$t->run();

my $request = "GET / HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a";

my $first = stream('127.0.0.1:' . port(8081));
like($first->io($request, read_timeout => 5, length => 1), qr/HTTP/,
	'first client');
is(get(8081), '', 'second client of the same server');
like(get(8082), qr/HTTP/, 'client of the other server');

is(stream('127.0.0.1:' . port(8083))->read(), 'set.example:mapped',
	'set and map');
is(dgram('127.0.0.1:' . port(8984))->io('x'), 'udp.example', 'udp return');

$t->stop();

is($t->read_file('udp.log'), "udp.example\n", 'udp access log');

sub get {
	my ($port) = @_;
	local $SIG{PIPE} = 'IGNORE';
	return stream('127.0.0.1:' . port($port))->io($request, length => 1) // '';
}
