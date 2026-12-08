#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM /;
use POSIX qw/ WNOHANG /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/http/)->plan(10);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen %%PORT_8080%%;
        listen %%PORT_8083%%;
        return 200 "wildcard";
    }

    server {
        listen 127.0.0.1:%%PORT_8080%%;
        return 200 "specific";
    }

    server {
        listen 192.0.2.1:%%PORT_8083%%;
        return 200 "absent";
    }

    server {
        listen 127.0.0.1:%%PORT_8084%%;
        listen 127.0.0.2:%%PORT_8084%%;
        return 200 "specific";
    }
}

END

$t->run();

my %found = sockets();

is(scalar @{$found{port(8080)} || []}, 1, 'no bind: one socket on the wildcard');
is(body('127.0.0.1', port(8080)), 'specific', 'no bind: server by local address');
is(body('127.0.0.2', port(8080)), 'wildcard', 'no bind: other address to wildcard');

is(scalar @{$found{port(8083)} || []}, 1, 'address not on the host: wildcard only');
is(body('127.0.0.1', port(8083)), 'wildcard', 'address not on the host: wildcard');

is(scalar @{$found{port(8084)} || []}, 2, 'no wildcard: socket per address');

$t->stop();

my $p = port(8081);

for my $opt ('bind', 'backlog=64') {
	my $log = refused($t, $opt);
	like($log, qr/bind\(\) to 0\.0\.0\.0:$p failed \(98: Address already in use\)/,
		"$opt beside wildcard: wildcard bind fails");
	unlike($log, qr/bind\(\) to 127\.0\.0\.1:$p failed/,
		"$opt beside wildcard: specific bound first");
}

###############################################################################

sub refused {
	my ($n, $opt) = @_;
	my $d = $n->testdir();
	unlink "$d/bind.log", "$d/bind.err";
	$n->write_file_expand('bind.conf', "%%TEST_GLOBALS%%\ndaemon off;\n"
		. "events {\n}\nhttp {\n    %%TEST_GLOBALS_HTTP%%\n"
		. "    server {\n        listen %%PORT_8081%%;\n"
		. "        listen 127.0.0.1:%%PORT_8081%% $opt;\n        return 200 x;\n"
		. "    }\n}\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', "$d/bind.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'bind.conf', '-e', 'bind.log')
			or POSIX::_exit(1);
	}

	my $started = 0;
	for (1 .. 1000) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
		$started = 1, last if $_ == 1000;
	}

	if ($started) {
		kill 'TERM', $pid;
		waitpid($pid, 0);
		return 'started';
	}

	local $/;
	my $log = '';
	for my $f ("$d/bind.log", "$d/bind.err") {
		open my $l, '<', $f or next;
		$log .= <$l> // '';
	}
	return $log;
}

sub body {
	my ($host, $port) = @_;
	my $s = IO::Socket::IP->new(Proto => 'tcp', PeerAddr => "$host:$port")
		or return 'refused';
	print $s "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
	local $/;
	my $r = <$s> // '';
	$r =~ s/^.*?\r\n\r\n//s;
	return $r;
}

sub sockets {
	my %found;
	for my $family (2, 10) {
		socket(my $nl, 16, SOCK_DGRAM, 4) or return;
		my $req = pack('CCCCL', $family, 6, 1 << 6, 0, 0xffffffff)
			. "\0" x 48;
		my $msg = pack('LSSLL', 16 + length($req), 20, 0x301, 1, 0) . $req;
		send($nl, $msg, 0) or return;
		my $done = 0;
		while (!$done) {
			my $buf;
			last unless defined recv($nl, $buf, 65536, 0);
			last unless length $buf;
			while (length($buf) >= 16) {
				my ($len, $type) = unpack('LS', $buf);
				last if $len < 16;
				my $body = substr($buf, 16, $len - 16);
				$buf = substr($buf, ($len + 3) & ~3);
				if ($type == 3 || $type == 2) { $done = 1; last; }
				next unless $type == 20 && length($body) >= 72;
				my ($sport) = unpack('n', substr($body, 4, 2));
				push @{$found{$sport}}, 1;
			}
		}
		close $nl;
	}
	return %found;
}

###############################################################################
