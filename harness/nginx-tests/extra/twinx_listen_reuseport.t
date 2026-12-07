#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# "listen ... reuseport" with two workers: one listening socket for each worker
# (ngx_clone_listening), each worker holding only its own; without reuseport,
# one socket that both workers hold.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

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

###############################################################################

my %reuse = map { $_ => 1 } listening(port(8080));
my %plain = map { $_ => 1 } listening(port(8081));

is(scalar keys %reuse, 2, 'reuseport, a listening socket for each worker');
is(scalar keys %plain, 1, 'no reuseport, one listening socket');

my $master = $t->read_file('nginx.pid');
chomp $master;

my @workers = workers($master);
is(scalar @workers, 2, 'two workers');

# A worker closes the others' sockets as it starts; it is given some time.
my (@own, @shared);
for (1 .. 50) {
	@own = map { join ',', sort grep { $reuse{$_} } sockets($_) } @workers;
	@shared = map { join ',', sort grep { $plain{$_} } sockets($_) } @workers;
	last if !grep { /,/ || $_ eq '' } @own;
	select undef, undef, undef, 0.1;
}

is(scalar(grep { $reuse{$_} } @own), 2, 'reuseport, each worker holds one');
isnt($own[0] // '', $own[1] // '', 'reuseport, each worker its own');
is(join(' ', @shared), join(' ', (keys %plain) x 2),
	'no reuseport, both workers hold the one socket');

###############################################################################

# The inodes of the sockets listening on the port, as /proc/net/tcp shows them.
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

# The inodes of the sockets a process holds, each once.
sub sockets {
	my ($pid) = @_;
	my %inodes;
	for my $fd (glob "/proc/$pid/fd/*") {
		my $link = readlink($fd) // next;
		$inodes{$1} = 1 if $link =~ /^socket:\[(\d+)\]$/;
	}
	return keys %inodes;
}

###############################################################################
