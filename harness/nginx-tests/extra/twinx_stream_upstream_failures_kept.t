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

my @balancers = ('', 'least_conn;', 'hash $remote_addr;',
	'hash $remote_addr consistent;', 'random;');

my $t = Test::Nginx->new()->has(qw/stream stream_upstream_hash
	stream_upstream_least_conn stream_upstream_random/)
	->plan(4 * @balancers + 1);

my $servers = '';

for my $i (0 .. $#balancers) {
	my ($dead, $full) = (8080 + $i, 8085 + $i);
	$servers .= <<EOF;
    upstream dead$i {
        $balancers[$i]
        server 127.0.0.1:8091 fail_timeout=4s;
        server 127.0.0.1:8092 fail_timeout=4s;
    }

    upstream full$i {
        $balancers[$i]
        server 127.0.0.1:8091 fail_timeout=4s;
        server 127.0.0.1:8093 max_conns=1;
    }

    server {
        listen     127.0.0.1:$dead;
        proxy_pass dead$i;
    }

    server {
        listen     127.0.0.1:$full;
        proxy_pass full$i;
    }

EOF
}

$t->write_file_expand('nginx.conf', <<EOF);

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

$servers
    upstream single {
        server 127.0.0.1:8091 fail_timeout=4s;
    }

    server {
        listen     127.0.0.1:8090;
        proxy_pass single;
    }
}

EOF

my $live = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8093),
	Listen => 50,
	Reuse => 1
)
	or die "Can't listen: $!\n";

$t->run();

my @held;

for my $i (0 .. $#balancers) {
	push @held, client(8085 + $i);
	push @held, $live->accept() if IO::Select->new($live)->can_read(5);
}

my (@dead, @full);

for my $i (0 .. $#balancers) {
	closed(8080 + $i) for 1 .. 4;
	closed(8085 + $i) for 1 .. 4;
	push @dead, tried($t, 8080 + $i);
	push @full, tried($t, 8085 + $i);
}

closed(8090) for 1 .. 4;
is(tried($t, 8090), 4, 'single server tried each time');

select undef, undef, undef, 5.2;

for my $i (0 .. $#balancers) {
	my $name = $balancers[$i] || 'round robin';

	closed(8080 + $i);
	closed(8085 + $i);

	is($dead[$i], 2, "$name - all dead, not tried again");
	is(tried($t, 8080 + $i), 4, "$name - all dead, tried after timeout");
	is($full[$i], 1, "$name - dead and full, not tried again");
	is(tried($t, 8085 + $i), 2, "$name - dead and full, tried after timeout");
}

sub client {
	my ($port) = @_;
	return IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port)
	)
		or die "Can't connect to nginx: $!\n";
}

sub closed {
	my ($port) = @_;
	my $s = client($port);
	sysread($s, my $buf, 1) if IO::Select->new($s)->can_read(5);
}

sub tried {
	my ($t, $port) = @_;
	my $p = port($port);
	my $n = () = $t->read_file('error.log')
		=~ /connect\(\) failed .*server: 127\.0\.0\.1:$p, upstream/g;
	return $n;
}
