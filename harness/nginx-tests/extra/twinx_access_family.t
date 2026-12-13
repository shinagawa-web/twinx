#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::IP;
use IO::Socket::UNIX;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http access realip rewrite unix/)
	->has(qw/stream stream_access stream_realip stream_return/)->plan(46);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        listen       [::]:%%PORT_8081%% ipv6only=off;
        listen       unix:%%TESTDIR%%/http.sock;
        server_name  localhost;

        location /only6 {
            allow ::/0;
            deny all;
        }

        location /deny6 {
            deny ::/0;
        }

        location /deny4 {
            deny 0.0.0.0/0;
        }

        location /mixed {
            allow 10.0.0.0/8;
            deny ::/0;
        }

        location /mapped6 {
            deny ::ffff:127.0.0.1;
        }

        location /order {
            deny ::/0;
            allow 127.0.0.1;
            deny all;
        }

        location /unix {
            allow unix:;
            deny all;
        }

        location /denyunix {
            deny unix:;
        }
    }

    server {
        listen       [::]:%%PORT_8086%% ipv6only=off;
        listen       unix:%%TESTDIR%%/real6.sock;
        server_name  localhost;

        set_real_ip_from ::/0;
        real_ip_header X-Forwarded-For;

        location / {
            return 200 "$remote_addr";
        }
    }

    server {
        listen       unix:%%TESTDIR%%/realu.sock;
        server_name  localhost;

        set_real_ip_from unix:;
        real_ip_header X-Forwarded-For;

        location / {
            return 200 "$remote_addr";
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8082;
        listen       [::]:%%PORT_8083%% ipv6only=off;
        listen       unix:%%TESTDIR%%/only6.sock;
        allow ::/0;
        deny all;
        return ok;
    }

    server {
        listen       127.0.0.1:8084;
        listen       [::]:%%PORT_8085%% ipv6only=off;
        listen       unix:%%TESTDIR%%/deny6.sock;
        deny ::/0;
        return ok;
    }

    server {
        listen       unix:%%TESTDIR%%/sreal6.sock proxy_protocol;
        set_real_ip_from ::/0;
        return $remote_addr;
    }

    server {
        listen       unix:%%TESTDIR%%/srealu.sock proxy_protocol;
        set_real_ip_from unix:;
        return $remote_addr;
    }
}

END

$t->run();

my $d = $t->testdir();

my %expect = (
	'/only6'    => [403, 404, 403, 403],
	'/deny6'    => [404, 403, 403, 404],
	'/deny4'    => [403, 404, 403, 404],
	'/mixed'    => [404, 403, 404, 404],
	'/mapped6'  => [404, 404, 403, 404],
	'/order'    => [404, 403, 404, 403],
	'/unix'     => [403, 403, 403, 404],
	'/denyunix' => [404, 404, 404, 403],
);

my @peers = (
	[ 'IPv4', '127.0.0.1', 8080 ],
	[ 'IPv6', '::1', 8081 ],
	[ 'IPv4-mapped', '127.0.0.1', 8081 ],
	[ 'unix', "$d/http.sock" ],
);

for my $uri (sort keys %expect) {
	for my $i (0 .. $#peers) {
		my ($name, @to) = @{$peers[$i]};
		is(status(\@to, $uri), $expect{$uri}[$i], "$uri, $name client");
	}
}

is(body(["$d/real6.sock"], '10.1.1.1'), 'unix:',
	'set_real_ip_from ::/0 does not take a unix client');
is(body(["$d/realu.sock"], '10.1.1.1'), '10.1.1.1',
	'set_real_ip_from unix: takes a unix client');
is(body(['::1', 8086], '10.1.1.1'), '10.1.1.1',
	'set_real_ip_from ::/0 takes an IPv6 client');
is(body(['127.0.0.1', 8086], '10.1.1.1'), '::ffff:127.0.0.1',
	'set_real_ip_from ::/0 does not take an IPv4-mapped client');

is(stream_get(['127.0.0.1', 8082]), '', 'stream allow ::/0, IPv4 client');
is(stream_get(['::1', 8083]), 'ok', 'stream allow ::/0, IPv6 client');
is(stream_get(['127.0.0.1', 8083]), '',
	'stream allow ::/0, IPv4-mapped client');
is(stream_get(["$d/only6.sock"]), '', 'stream allow ::/0, unix client');
is(stream_get(['127.0.0.1', 8084]), 'ok', 'stream deny ::/0, IPv4 client');
is(stream_get(['::1', 8085]), '', 'stream deny ::/0, IPv6 client');
is(stream_get(['127.0.0.1', 8085]), '',
	'stream deny ::/0, IPv4-mapped client');
is(stream_get(["$d/deny6.sock"]), 'ok', 'stream deny ::/0, unix client');

my $pp = "PROXY TCP4 192.0.2.1 127.0.0.1 1234 5678\x0d\x0a";
is(stream_get(["$d/sreal6.sock"], $pp), 'unix:',
	'stream set_real_ip_from ::/0 does not take a unix client');
is(stream_get(["$d/srealu.sock"], $pp), '192.0.2.1',
	'stream set_real_ip_from unix: takes a unix client');

sub connect_to {
	my ($host, $port) = @{$_[0]};
	return IO::Socket::UNIX->new(Peer => $host) unless defined $port;
	return IO::Socket::IP->new(
		Proto => 'tcp',
		PeerHost => $host,
		PeerPort => port($port)
	);
}

sub status {
	my ($to, $uri) = @_;
	my $s = connect_to($to) or return 'refused';
	my $r = http_get($uri, socket => $s);
	return 'no answer' unless defined $r;
	return $r =~ m!^HTTP/1\.1 (\d+)! ? $1 : $r;
}

sub body {
	my ($to, $xff) = @_;
	my $s = connect_to($to) or return 'refused';
	my $r = http(<<EOF, socket => $s);
GET / HTTP/1.0
Host: localhost
X-Forwarded-For: $xff

EOF
	return 'no answer' unless defined $r;
	return $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : $r;
}

sub stream_get {
	my ($to, $send) = @_;
	my $s = connect_to($to) or return 'refused';
	$s->syswrite($send) if defined $send;
	my $r = '';
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(5);
		while ($s->sysread(my $buf, 1024)) {
			$r .= $buf;
		}
		alarm(0);
	};
	alarm(0);
	return $@ ? 'timeout' : $r;
}
