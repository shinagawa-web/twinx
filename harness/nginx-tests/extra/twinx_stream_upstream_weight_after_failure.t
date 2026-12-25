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

my $t = Test::Nginx->new()->has(qw/stream stream_return
	stream_upstream_least_conn/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
worker_processes 1;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    upstream one {
        server 127.0.0.1:8091 weight=20 max_fails=1 fail_timeout=2s;
        server 127.0.0.1:8092 weight=10;
    }

    upstream half {
        server 127.0.0.1:8091 weight=20 max_fails=2 fail_timeout=2s;
        server 127.0.0.1:8092 weight=10;
    }

    upstream least {
        least_conn;
        server 127.0.0.1:8091 weight=20 max_fails=1 fail_timeout=2s;
        server 127.0.0.1:8092 weight=10;
    }

    server {
        listen     127.0.0.1:8080;
        proxy_pass one;
    }

    server {
        listen     127.0.0.1:8081;
        proxy_pass half;
    }

    server {
        listen     127.0.0.1:8082;
        proxy_pass least;
    }

    server {
        listen     127.0.0.1:8092;
        return     B;
    }
}

EOF

$t->run();

is(order(8080, 1), 'B', 'max_fails 1 - failure');
is(order(8081, 1), 'B', 'max_fails 2 - failure');
is(order(8082, 1), 'B', 'least_conn - failure');

my $back = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8091),
	Listen => 50,
	Reuse => 1
)
	or die "Can't listen: $!\n";

is(order(8081, 24, $back), 'BABABABAABAABAABAABAABAA',
	'max_fails 2 - half of the weight');

select undef, undef, undef, 3.2;

is(order(8080, 24, $back), 'BBBBBBABABABABABAABAABAA',
	'max_fails 1 - weight from zero');
is(order(8082, 24, $back), 'BBBBBBABABABABABAABAABAA',
	'least_conn - weight from zero');

sub order {
	my ($port, $count, $back) = @_;
	return join '', map { server($port, $back) } 1 .. $count;
}

sub server {
	my ($port, $back) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port)
	)
		or die "Can't connect to nginx: $!\n";

	my $select = IO::Select->new($s, $back ? $back : ());
	my ($ready) = $select->can_read(5) or return '-';

	if ($back && $ready == $back) {
		my $c = $back->accept();
		syswrite($c, 'A');
		close $c;
	}

	my $got = '';
	while (IO::Select->new($s)->can_read(5)) {
		sysread($s, $got, 1, length $got) or last;
	}
	return $got;
}
