#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_upstream_zone/)
	->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format tried "$server_port $upstream_addr";
    access_log %%TESTDIR%%/tried.log tried;

    upstream dead {
        zone dead 64k;
        server 127.0.0.1:8091 max_fails=1 fail_timeout=60s;
        server 127.0.0.1:8092;
    }

    upstream turns {
        zone turns 64k;
        server 127.0.0.1:8092;
        server 127.0.0.1:8093;
        server 127.0.0.1:8094;
    }

    server {
        listen     127.0.0.1:8080;
        proxy_pass dead;
    }

    server {
        listen     127.0.0.1:8081;
        proxy_pass turns;
    }

    server {
        listen     127.0.0.1:8082;
        return     $pid;
    }

    server {
        listen     127.0.0.1:8092;
        return     A;
    }

    server {
        listen     127.0.0.1:8093;
        return     B;
    }

    server {
        listen     127.0.0.1:8094;
        return     C;
    }
}

EOF

$t->run();

my $one = server(8082);
stop($one);
my $two = server(8082);

my $dead = server(8080);
my $turns = server(8081);

kill 'CONT', $one;
stop($two);

my $other = server(8082);
$dead .= server(8080) . server(8080);
$turns .= server(8081) . server(8081);

kill 'CONT', $two;
$t->stop();

ok($one ne $two && $other eq $one, 'both workers answered');
is($dead, 'AAA', 'live server answers in both workers');
is(tried($t, 8080, 8091), 1, 'dead server tried by one worker only');
is($turns, 'ABC', 'round robin goes on in the other worker');

sub server {
	my ($port) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port)
	)
		or die "Can't connect to nginx: $!\n";

	my $got = '';
	while (IO::Select->new($s)->can_read(5)) {
		sysread($s, $got, 16, length $got) or last;
	}
	return $got;
}

sub tried {
	my ($t, $port, $peer) = @_;
	($port, $peer) = (port($port), port($peer));
	return scalar grep { /^$port .*127\.0\.0\.1:$peer\b/ }
		split /\n/, $t->read_file('tried.log');
}

sub stop {
	my ($pid) = @_;
	kill 'STOP', $pid;

	for (1 .. 100) {
		last unless grep {
			my $f;
			!(open($f, '<', $_) && <$f> =~ /^\d+ \(.*\) T /);
		} glob "/proc/$pid/task/*/stat";
		select undef, undef, undef, 0.01;
	}
}
