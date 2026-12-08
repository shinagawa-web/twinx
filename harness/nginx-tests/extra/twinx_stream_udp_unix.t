#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;
use Socket qw/ PF_UNIX SOCK_DGRAM pack_sockaddr_un /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return/)->plan(7);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format   u  "$remote_addr $server_addr";

    server {
        listen       unix:%%TESTDIR%%/return.sock udp;
        access_log   %%TESTDIR%%/return.log u;
        return       "$remote_addr $server_addr";
    }

    server {
        listen       unix:%%TESTDIR%%/proxy.sock udp;
        access_log   %%TESTDIR%%/proxy.log u;
        proxy_pass   127.0.0.1:%%PORT_8981_UDP%%;
        proxy_responses 1;
        proxy_timeout 2s;
    }
}

END

$t->run_daemon(\&udp_daemon, port(8981), $t);
$t->run();
$t->waitforfile($t->testdir . '/' . port(8981));

my $d = $t->testdir();

is(ask("$d/return.sock", 'a', "$d/c1.sock"), "unix:$d/c1.sock unix:$d/return.sock", 'bound client gets the reply');
is(ask("$d/return.sock", 'b', "$d/c2.sock"), "unix:$d/c2.sock unix:$d/return.sock", 'second bound client');
is(ask("$d/proxy.sock", 'hello', "$d/c3.sock"), 'got:hello', 'proxied reply to a bound client');
is(ask("$d/proxy.sock", 'again', "$d/c3.sock"), 'got:again', 'proxied reply to the same client');

ask("$d/return.sock", 'c');

like(lines('return.log', 3), qr/^unix:\Q$d\E\/c1\.sock unix:\Q$d\E\/return\.sock\nunix:\Q$d\E\/c2\.sock unix:\Q$d\E\/return\.sock\nunix: unix:\Q$d\E\/return\.sock\n$/, 'remote_addr of bound and unbound clients');
like(lines('proxy.log', 2), qr/^(unix:\Q$d\E\/c3\.sock unix:\Q$d\E\/proxy\.sock\n){2}$/, 'remote_addr of proxied client');
is(ask("$d/return.sock", 'd', "$d/c1.sock.2"), "unix:$d/c1.sock.2 unix:$d/return.sock", 'another path');

sub ask {
	my ($to, $data, $bound) = @_;

	socket(my $s, PF_UNIX, SOCK_DGRAM, 0) or die "socket: $!";
	if ($bound) {
		unlink $bound;
		bind($s, pack_sockaddr_un($bound)) or die "bind: $!";
	}
	send($s, $data, 0, pack_sockaddr_un($to)) or die "send: $!";
	return '' unless $bound;

	my ($reply, $rin) = ('', '');
	vec($rin, fileno($s), 1) = 1;
	recv($s, $reply, 65536, 0) if select($rin, undef, undef, 5);
	return $reply;
}

sub lines {
	my ($name, $want) = @_;
	my $text = '';
	for (1 .. 50) {
		if (open my $fh, '<', "$d/$name") { local $/; $text = <$fh> // ''; }
		my $n = () = $text =~ /\n/g;
		last if $n >= $want;
		select undef, undef, undef, 0.1;
	}
	return $text;
}

sub udp_daemon {
	my ($port, $t) = @_;

	my $socket = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $!\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	my $data;

	while (my $peer = $socket->recv($data, 65536)) {
		$socket->send("got:$data", 0, $peer);
	}
}
