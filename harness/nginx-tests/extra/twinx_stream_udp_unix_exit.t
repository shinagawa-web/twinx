#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::UNIX;
use POSIX qw/ WNOHANG /;
use Socket qw/ SOCK_DGRAM /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return unix/)->plan(25);

my $d = $t->testdir();

for my $master (qw/on off/) {
	for my $sig (qw/QUIT TERM/) {
		my $name = "master_process $master, $sig";
		conf("daemon off; master_process $master;");
		my $pid = start();
		is(answer(), 'one', "$name, answers");
		kill $sig, $pid;
		ok(ended($pid), "$name, ends");
		ok(!-e "$d/udp.sock", "$name, udp file is gone");
		ok(!-e "$d/tcp.sock", "$name, tcp file is gone");
		unlink "$d/udp.sock", "$d/tcp.sock";
	}
}

conf('daemon off;');
my $pid = start();
kill 'QUIT', $pid;
ended($pid);
$pid = start();
is(answer(), 'one', 'a second start answers');
kill 'TERM', $pid;
ended($pid);
unlink "$d/udp.sock", "$d/tcp.sock";

conf('daemon on;');
waitpid(start(), 0);
my $old = master();
kill 'USR2', $old;
ok(wait_for(sub { -e "$d/nginx.pid.oldbin" && -s "$d/nginx.pid" }),
	'new binary runs');
my $new = master();
kill 'QUIT', $new;
ok(wait_for(sub { !-e "$d/nginx.pid.oldbin" }), 'new binary ends');
is(answer(), 'one', 'file stays for the old binary');

kill 'USR2', $old;
ok(wait_for(sub { -e "$d/nginx.pid.oldbin" && -s "$d/nginx.pid" }),
	'new binary runs again');
$new = master();
kill 'QUIT', $old;
ok(wait_for(sub { !-e "$d/nginx.pid.oldbin" }), 'old binary ends');
is(answer(), 'one', 'file stays for the new binary');

select undef, undef, undef, 0.3;
kill 'QUIT', $new;
ok(wait_for(sub { !-e "$d/nginx.pid" }), 'new binary ends after the old one');
ok(!-e "$d/udp.sock", 'file is gone with the last binary');

undef $t;

sub conf {
	my ($main) = @_;
	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

$main

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen  unix:$d/udp.sock udp;
        return  one;
    }

    server {
        listen  unix:$d/tcp.sock;
        return  one;
    }
}

EOF
}

sub start {
	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;
	if ($pid == 0) {
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
			'-e', 'error.log')
			or POSIX::_exit(1);
	}
	wait_for(sub { -s "$d/nginx.pid" });
	return $pid;
}

sub master {
	my $pid = $t->read_file('nginx.pid');
	chomp $pid;
	return $pid;
}

sub ended {
	my ($pid) = @_;
	return 1 if wait_for(sub { waitpid($pid, WNOHANG) == $pid });
	kill 'KILL', $pid;
	waitpid($pid, 0);
	return 0;
}

sub wait_for {
	my ($check) = @_;
	for (1 .. 200) {
		return 1 if $check->();
		select undef, undef, undef, 0.05;
	}
	return 0;
}

sub answer {
	unlink "$d/client.sock";
	my $s = IO::Socket::UNIX->new(
		Type => SOCK_DGRAM,
		Peer => "$d/udp.sock",
		Local => "$d/client.sock"
	)
		or return "connect: $!";
	$s->syswrite('x');
	IO::Select->new($s)->can_read(5) or return 'timeout';
	$s->sysread(my $r, 4096);
	return $r;
}
