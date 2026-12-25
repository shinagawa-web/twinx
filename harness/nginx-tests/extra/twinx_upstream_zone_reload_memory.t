#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy upstream_zone stream/)
	->has(qw/stream_return stream_upstream_zone/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream one {
        zone one 64k;
        server 127.0.0.1:8081;
        server 127.0.0.1:8081;
    }

    upstream two {
        zone two 64k;
        least_conn;
        server 127.0.0.1:8081;
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /one {
            proxy_pass http://one;
        }

        location /two {
            proxy_pass http://two;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "ok $uri";
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    upstream three {
        zone three 64k;
        server 127.0.0.1:8083;
        server 127.0.0.1:8083;
    }

    server {
        listen      127.0.0.1:8082;
        proxy_pass  three;
    }

    server {
        listen      127.0.0.1:8083;
        return      "ok three";
    }
}

EOF

$t->run();

my $reloads = reload($t);
my $first = mappings($t);
$reloads += reload($t) for 2 .. 20;

is($reloads, 20, 'reloads');
cmp_ok($first, '>', 0, 'shared mappings');
is(mappings($t), $first, 'shared mappings after the last reload');

like(http_get('/one'), qr!ok /one$!, 'first upstream');
like(http_get('/two'), qr!ok /two$!, 'second upstream');
is(stream('127.0.0.1:' . port(8082))->read(), 'ok three', 'stream upstream');

sub reload {
	my ($t) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect to nginx: $!\n";
	syswrite($s, "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n");
	my $got = '';
	while ($got !~ /ok \/one$/ && IO::Select->new($s)->can_read(5)) {
		sysread($s, $got, 4096, length $got) or last;
	}
	sleep 0.1;
	kill 'HUP', $t->read_file('nginx.pid');
	my $closed = IO::Select->new($s)->can_read(2)
		&& !sysread($s, my $buf, 1);
	sleep 0.1;
	return $closed ? 1 : 0;
}

sub mappings {
	my ($t) = @_;
	my $pid = $t->read_file('nginx.pid');
	chomp $pid;
	open my $maps, '<', "/proc/$pid/maps" or die "Can't open maps: $!\n";
	return scalar grep { m!/dev/zero \(deleted\)! } <$maps>;
}
