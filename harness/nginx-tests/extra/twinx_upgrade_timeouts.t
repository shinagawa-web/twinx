#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_RCVBUF /;
use Time::HiRes qw/ time /;

my $t = Test::Nginx->new()->has(qw/http proxy/)->plan(11);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    error_log %%TESTDIR%%/info.log info;

    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection upgrade;
    proxy_read_timeout 5s;
    proxy_send_timeout 5s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /read {
            proxy_pass http://127.0.0.1:8081;
            proxy_read_timeout 1s;
        }

        location /send {
            proxy_pass http://127.0.0.1:8081;
            proxy_send_timeout 1s;
        }
    }
}

EOC

$t->run_daemon(\&daemon, port(8081));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

my @rows = (
	[ 'silent server', '/read', 0, 0.7, 3.5, 1 ],
	[ 'server that does not read', '/send', 1, 0.7, 4.2, 1 ],
	[ 'send timeout with nothing to send', '/send/quiet', 0, 2, 4.2, 0 ],
);

my @got = connections(map { [ @$_[1, 2] ] } @rows);

$t->stop();
my $log = $t->read_file('info.log');

for my $n (0 .. $#rows) {
	my ($name, $uri, undef, $least, $most, $logged) = @{$rows[$n]};
	my ($answer, $took) = @{$got[$n]};
	my ($line) = grep { /upstream timed out.*"GET \Q$uri\E / } split /\n/, $log;

	like($answer, qr/^HTTP\/1\.1 101 /, $name);
	ok($took >= $least && $took < $most, "$name, time")
		or diag("took $took, expected $least to $most");

	if (!$logged) {
		is($line, undef, "$name, log");
		next;
	}

	like($line, qr/ \[info\] /, "$name, log level");
	like($line, qr!upstream timed out \(110: Connection timed out\) while proxying upgraded connection, client: 127\.0\.0\.1, server: localhost, request: "GET $uri HTTP/1\.1", upstream: "http://127\.0\.0\.1:\d+$uri", host: "localhost"$!,
		"$name, log");
}

sub connections {
	my (@wanted) = @_;
	my ($read, $write, %all, @all) = (IO::Select->new(), IO::Select->new());

	local $SIG{PIPE} = 'IGNORE';

	for (@wanted) {
		my ($uri, $flood) = @$_;
		my $s = IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8080))
			or die "Can't connect to nginx: $!\n";
		$s->syswrite("GET $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0aUpgrade: foo\x0d\x0a"
			. "Connection: upgrade\x0d\x0a\x0d\x0a");
		$s->blocking(0);

		my $one = { s => $s, flood => $flood, start => time(), answer => '', took => 99 };
		push @all, $one;
		$all{$s} = $one;
		$read->add($s);
	}

	my ($until, $data) = (time() + 8, 'x' x 65536);

	while ($read->count() && time() < $until) {
		for my $s ($read->can_read(0.02)) {
			my $one = $all{$s};
			if (sysread($s, $one->{answer}, 65536, length $one->{answer})) {
				$write->add($s) if $one->{flood};
				next;
			}
			$one->{took} = time() - $one->{start};
			$read->remove($s);
			$write->remove($s);
			close $s;
		}

		syswrite($_, $data) for $write->can_write(0);
	}

	return map { [ $_->{answer}, $_->{took} ] } @all;
}

sub daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";
	setsockopt($server, SOL_SOCKET, SO_RCVBUF, 8192);

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			answer($client);
			exit 0;
		}

		close $client;
	}
}

sub answer {
	my ($c) = @_;
	my $got = '';

	while ($got !~ /\x0d\x0a\x0d\x0a/) {
		sysread($c, $got, 4096, length $got) or return;
	}

	$c->syswrite("HTTP/1.1 101 Switching\x0d\x0aUpgrade: foo\x0d\x0aConnection: upgrade\x0d\x0a\x0d\x0a");
	select undef, undef, undef, $got =~ /quiet/ ? 2.5 : 7;
}
