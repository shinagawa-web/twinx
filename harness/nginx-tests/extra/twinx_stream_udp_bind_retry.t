#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Select;
use IO::Socket::INET;
use IO::Socket::UNIX;
use POSIX qw/ WNOHANG /;
use Socket qw/ SOCK_DGRAM /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return unix/)->plan(12);

my $d = $t->testdir();
my $unix = "server { listen unix:$d/a.sock udp; return a; }";
my $inet = 'server { listen 127.0.0.1:%%PORT_8980_UDP%% udp; return b; }';

for (['unix first', $unix, $inet], ['unix last', $inet, $unix]) {
	my ($name, @servers) = @$_;

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;
error_log retry.log notice;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    $servers[0]
    $servers[1]
}

EOF

	unlink "$d/retry.log", "$d/a.sock";

	my $holder = IO::Socket::INET->new(Proto => 'udp',
		LocalAddr => '127.0.0.1:' . port(8980))
		or die "Can't hold port: $!\n";

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;
	if ($pid == 0) {
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
			'-e', 'retry.log')
			or POSIX::_exit(1);
	}

	my $tries = qr/try again to bind\(\)/;
	ok(wait_for(sub { (() = slurp() =~ /$tries/g) >= 2 }),
		"$name, two tries while the port is held");
	undef $holder;

	my $ended;
	wait_for(sub { -s "$d/nginx.pid"
		|| ($ended = waitpid($pid, WNOHANG) == $pid) });
	ok(!$ended, "$name, starts");
	is(answer("$d/a.sock"), 'a', "$name, unix socket answers");
	is(answer(port(8980)), 'b', "$name, port answers");

	my $log = slurp();
	is(() = $log =~ /$tries/g, 2, "$name, third try works");
	unlike($log, qr/bind\(\) to unix:/, "$name, unix socket is bound once");

	next if $ended;
	kill 'TERM', $pid;
	waitpid($pid, 0);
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
	my ($to) = @_;
	unlink "$d/client.sock";
	my $s = $to =~ /^\d+$/
		? IO::Socket::INET->new(Proto => 'udp', PeerAddr => "127.0.0.1:$to")
		: IO::Socket::UNIX->new(Type => SOCK_DGRAM, Peer => $to,
			Local => "$d/client.sock");
	return "connect: $!" unless $s;
	$s->syswrite('x');
	IO::Select->new($s)->can_read(2) or return 'timeout';
	$s->sysread(my $r, 4096) or return "read: $!";
	return $r;
}

sub slurp {
	open my $fh, '<', "$d/retry.log" or return '';
	local $/;
	return <$fh> // '';
}
