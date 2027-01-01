#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::INET;
use POSIX qw/ WNOHANG /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'not linux') unless $^O eq 'linux';

my $t = Test::Nginx->new()->has(qw/stream stream_return/)->plan(18);

my $d = $t->testdir();

my $backend = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

conf('nginx', 4, 'server { listen 127.0.0.1:%%PORT_8981_UDP%% udp; return z; }');
my $pid = start('nginx');

is(sockets(8980), 4, 'a socket for each worker');
is(answers(8980), 40, 'answers before the reload');
is(sockets(8981), 1, 'the other port is bound');

my @held = session();

conf('nginx', 2, '');
kill 'HUP', $pid;

ok(wait_for(sub { sockets(8980) == 2 }), 'reload, sockets of old workers closed');
ok(wait_for(sub { sockets(8981) == 0 }), 'reload, removed port closed');
is(answers(8980), 40, 'reload, all are answered');
is(answers(8980), 40, 'reload, all are answered again');
is(exchange(@held), 'there back', 'reload, old session goes on');

close $_ for @held;
@held = session();

kill 'QUIT', $pid;

ok(wait_for(sub { sockets(8980) == 0 }), 'quit, sockets closed');
is(waitpid($pid, WNOHANG), 0, 'quit, master waits for the session');

conf('second', 2, '');
my $second = start('second');

is(sockets(8980), 2, 'quit, sockets of the new start only');
is(answers(8980), 40, 'quit, the new start answers all');
is(answers(8980), 40, 'quit, the new start answers all again');
is(exchange(@held), 'there back', 'quit, old session goes on');

close $_ for @held;
ok(ended($pid), 'quit, ends after the session');
is(answers(8980), 40, 'the new start answers after the end');

kill 'QUIT', $second;
ok(ended($second), 'the new start ends');
is(sockets(8980), 0, 'no socket is left');

undef $t;

sub conf {
	my ($name, $workers, $more) = @_;
	$t->write_file_expand("$name.conf", <<"EOF");

%%TEST_GLOBALS%%

daemon off;
pid $d/$name.run;
worker_processes $workers;

events {
}

stream {
    server {
        listen  127.0.0.1:%%PORT_8980_UDP%% udp reuseport;
        return  one;
    }

    server {
        listen      127.0.0.1:8080;
        proxy_pass  127.0.0.1:8081;
    }

    $more
}

EOF
	my $conf = $t->read_file("$name.conf");
	$conf =~ s/^pid .*nginx\.pid;$//m;
	$t->write_file("$name.conf", $conf);
}

sub start {
	my ($name) = @_;
	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;
	if ($pid == 0) {
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', "$name.conf",
			'-e', 'error.log')
			or POSIX::_exit(1);
	}
	wait_for(sub { -s "$d/$name.run" }) or die "Can't start $name\n";
	select undef, undef, undef, 0.3;
	return $pid;
}

sub sockets {
	my ($port) = @_;
	my $name = sprintf '0100007F:%04X', port($port);
	open my $fh, '<', '/proc/net/udp' or die "Can't open /proc/net/udp: $!\n";
	return scalar grep { (split)[1] eq $name } <$fh>;
}

sub answers {
	my ($port) = @_;
	my @clients = map { IO::Socket::INET->new(Proto => 'udp',
		PeerAddr => '127.0.0.1:' . port($port)) or die "socket: $!\n" } 1 .. 40;
	syswrite $_, 'x' for @clients;
	my $left = IO::Select->new(@clients);
	my $n = 0;
	while ($left->count() && (my @ready = $left->can_read(1))) {
		for (@ready) {
			my $r = '';
			sysread($_, $r, 16);
			$n++ if $r eq 'one';
			$left->remove($_);
		}
	}
	return $n;
}

sub session {
	my $client = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080))
		or die "Can't connect: $!\n";
	IO::Select->new($backend)->can_read(5) or die "No connection\n";
	return ($client, scalar $backend->accept());
}

sub exchange {
	my ($client, $upstream) = @_;
	syswrite $client, 'there';
	my $got = receive($upstream);
	syswrite $upstream, 'back';
	return "$got " . receive($client);
}

sub receive {
	my ($s) = @_;
	IO::Select->new($s)->can_read(5) or return 'timeout';
	my $n = sysread($s, my $data, 1024);
	return $n ? $data : 'EOF';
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
	for (1 .. 100) {
		return 1 if $check->();
		select undef, undef, undef, 0.05;
	}
	return 0;
}
