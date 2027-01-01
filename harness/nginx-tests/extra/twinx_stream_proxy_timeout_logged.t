#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::INET;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream/)->plan(5);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen         127.0.0.1:8080;
        proxy_pass     127.0.0.1:8082;
        proxy_timeout  1s;
        error_log      %%TESTDIR%%/silent.log info;
    }

    server {
        listen         127.0.0.1:8081;
        proxy_pass     127.0.0.1:8082;
        error_log      %%TESTDIR%%/closed.log info;
    }
}

EOF

$t->run_daemon(\&silent_daemon, port(8082));
$t->waitforsocket('127.0.0.1:' . port(8082));
$t->run();

my $s = session(port(8080));
ok(IO::Select->new($s)->can_read(5), 'silent session ends');
close $s;

close session(port(8081));

my $line = logged('silent.log', qr/timed out|disconnected/);
like($line, qr/\[info\] .*\*\d+ connection timed out \(110: .*?\) while/,
	'timeout logged');
like($line, qr/ while proxying connection, client: .*, upstream: "127\.0\.0\.1:\d+", bytes from/, 'with what it did');
unlike($t->read_file('silent.log'), qr/disconnected/, 'nobody disconnected');
like(logged('closed.log', qr/timed out|disconnected/),
	qr/\[info\] .* client disconnected, bytes from/, 'client disconnected');

undef $t;

sub session {
	my ($port) = @_;
	return IO::Socket::INET->new(PeerAddr => "127.0.0.1:$port")
		|| die "Can't connect: $!\n";
}

sub logged {
	my ($file, $re) = @_;

	for (1 .. 50) {
		my ($line) = grep { $_ =~ $re } split /\n/, $t->read_file($file);
		return $line if defined $line;
		select undef, undef, undef, 0.1;
	}

	return '';
}

sub silent_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my @kept;
	while (my $client = $server->accept()) {
		push @kept, $client;
	}
}
