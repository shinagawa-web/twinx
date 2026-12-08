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

my $t = Test::Nginx->new()->has(qw/stream stream_return mail smtp/)->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen %%PORT_8080%%;
        listen %%PORT_8083%%;
        listen %%PORT_8090_UDP%% udp;
        return "wildcard";
    }

    server {
        listen 127.0.0.1:%%PORT_8080%%;
        listen 127.0.0.1:%%PORT_8090_UDP%% udp;
        return "specific";
    }

    server {
        listen 192.0.2.1:%%PORT_8083%%;
        return "absent";
    }

    server {
        listen 127.0.0.1:%%PORT_8084%%;
        listen 127.0.0.2:%%PORT_8084%%;
        return "specific";
    }
}

mail {
    auth_http http://127.0.0.1:%%PORT_8099%%/;

    server {
        listen %%PORT_8085%%;
        protocol smtp;
        server_name wildcard;
    }

    server {
        listen 127.0.0.1:%%PORT_8085%%;
        protocol smtp;
        server_name specific;
    }
}

END

$t->run();

my %tcp = sockets(6, 1 << 10);
my %udp = sockets(17, 0xffffffff);

is(scalar @{$tcp{port(8080)} || []}, 1, 'stream: one socket on the wildcard');
is(tcp_read('127.0.0.1', port(8080)), 'specific', 'stream: server by local address');
is(tcp_read('127.0.0.2', port(8080)), 'wildcard', 'stream: other address to wildcard');
is(scalar @{$tcp{port(8083)} || []}, 1, 'stream: address not on the host');
is(scalar @{$tcp{port(8084)} || []}, 2, 'stream: no wildcard, socket per address');

is(scalar @{$udp{port(8090)} || []}, 1, 'udp: one socket on the wildcard');
is(udp_read('127.0.0.1', port(8090)), 'specific', 'udp: server by local address');
is(udp_read('127.0.0.2', port(8090)), 'wildcard', 'udp: other address to wildcard');

is(scalar @{$tcp{port(8085)} || []}, 1, 'mail: one socket on the wildcard');
like(tcp_read('127.0.0.1', port(8085), 1), qr/^220 specific /, 'mail: server by local address');
like(tcp_read('127.0.0.2', port(8085), 1), qr/^220 wildcard /, 'mail: other address to wildcard');

$t->stop();

my $p = port(8081);
like(refused($t), qr/bind\(\) to 0\.0\.0\.0:$p failed \(98: Address already in use\)/,
	'stream bind beside wildcard: wildcard bind fails');

###############################################################################

sub refused {
	my ($n) = @_;
	my $d = $n->testdir();
	unlink "$d/bind.log", "$d/bind.err";
	$n->write_file_expand('bind.conf', "%%TEST_GLOBALS%%\ndaemon off;\n"
		. "events {\n}\nstream {\n    %%TEST_GLOBALS_STREAM%%\n"
		. "    server {\n        listen %%PORT_8081%%;\n"
		. "        listen 127.0.0.1:%%PORT_8081%% bind;\n        return x;\n"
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

sub tcp_read {
	my ($host, $port, $line) = @_;
	my $s = IO::Socket::IP->new(Proto => 'tcp', PeerAddr => "$host:$port")
		or return 'refused';
	if ($line) {
		my $r = <$s> // '';
		return $r;
	}
	local $/;
	return <$s> // '';
}

sub udp_read {
	my ($host, $port) = @_;
	my $s = IO::Socket::IP->new(Proto => 'udp', PeerAddr => "$host:$port")
		or return 'refused';
	$s->send('x');
	my $r = '';
	my $rin = '';
	vec($rin, fileno($s), 1) = 1;
	return 'timeout' unless select($rin, undef, undef, 3);
	$s->recv($r, 1024);
	return $r;
}

sub sockets {
	my ($proto, $states) = @_;
	my %found;
	for my $family (2, 10) {
		socket(my $nl, 16, SOCK_DGRAM, 4) or return;
		my $req = pack('CCCCL', $family, $proto, 0, 0, $states)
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
