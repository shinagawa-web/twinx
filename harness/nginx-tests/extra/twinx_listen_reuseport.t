#!/usr/bin/perl

# twinx-stage: 10

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/);

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 reuseport;
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "pid=$pid";
        }
    }
}

END

$t->plan(6)->run();

my %reuse = map { $_ => 1 } listening(port(8080));
my %plain = map { $_ => 1 } listening(port(8081));

is(scalar keys %reuse, 2, 'reuseport, a listening socket for each worker');
is(scalar keys %plain, 1, 'no reuseport, one listening socket');

my $master = $t->read_file('nginx.pid');
chomp $master;

my @workers = workers($master);
is(scalar @workers, 2, 'two workers');

my (@held, @polled, @shared, $epoll);
for (1 .. 50) {
	@held = map { join ',', sort grep { $reuse{$_} } sockets($_) } @workers;
	@shared = map { join ',', sort grep { $plain{$_} } sockets($_) } @workers;
	$epoll = grep { epolls($_) } @workers;
	@polled = map { join ',', sort grep { $reuse{$_} } polled($_) } @workers;
	last if $epoll == @workers && !grep { /,/ || $_ eq '' } @polled;
	select undef, undef, undef, 0.1;
}

my $all = join ',', sort keys %reuse;
is(join(' ', @held), "$all $all", 'reuseport, each worker holds both sockets');

SKIP: {
skip 'no eventpoll descriptor in a worker', 1 unless $epoll == @workers;

ok(@polled == 2 && $reuse{$polled[0]} && $reuse{$polled[1]}
	&& $polled[0] ne $polled[1], 'reuseport, each worker polls its own')
	or diag("polled: @polled");

}

is(join(' ', @shared), join(' ', (keys %plain) x 2),
	'no reuseport, both workers hold the one socket');

sub listening {
	my ($port) = @_;
	my $suffix = sprintf(':%04X', $port);
	open my $f, '<', '/proc/net/tcp' or return;
	my @inodes;
	while (<$f>) {
		my @f = split;
		next unless @f > 9 && $f[3] eq '0A';
		push @inodes, $f[9] if substr($f[1], -5) eq $suffix;
	}
	return @inodes;
}

sub workers {
	my ($ppid) = @_;
	my @pids;
	for my $stat (glob '/proc/[0-9]*/stat') {
		open my $f, '<', $stat or next;
		my $line = <$f> // next;
		push @pids, $1 if $line =~ /^(\d+) \(.*\) \S+ (\d+) / && $2 == $ppid;
	}
	return sort @pids;
}

sub sockets {
	my ($pid) = @_;
	my %inodes;
	for my $fd (glob "/proc/$pid/fd/*") {
		my $link = readlink($fd) // next;
		$inodes{$1} = 1 if $link =~ /^socket:\[(\d+)\]$/;
	}
	return keys %inodes;
}

sub epolls {
	my ($pid) = @_;
	my @fds;
	for my $fd (glob "/proc/$pid/fd/*") {
		my $link = readlink($fd) // next;
		push @fds, $1 if $link eq 'anon_inode:[eventpoll]' && $fd =~ m!/(\d+)$!;
	}
	return @fds;
}

sub polled {
	my ($pid) = @_;
	my %inodes;
	for my $epfd (epolls($pid)) {
		open my $f, '<', "/proc/$pid/fdinfo/$epfd" or next;
		while (<$f>) {
			next unless /^tfd:\s*(\d+)/;
			my $link = readlink("/proc/$pid/fd/$1") // next;
			$inodes{$1} = 1 if $link =~ /^socket:\[(\d+)\]$/;
		}
	}
	return keys %inodes;
}
