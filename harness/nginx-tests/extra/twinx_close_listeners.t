#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use IO::Socket::UNIX;
use POSIX qw/ WNOHANG /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite unix stream mail/)
	->plan(16);

my $d = $t->testdir();

my $backend = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalHost => '127.0.0.1',
	LocalPort => port(8090),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

conf($t, <<'END');
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8082 reuseport;
        listen       unix:%%TESTDIR%%/http.sock;
END

my $pid = fork();
die "Unable to fork(): $!\n" unless defined $pid;

if ($pid == 0) {
	exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
		'-e', 'error.log')
		or POSIX::_exit(1);
}

$t->waitforfile("$d/nginx.pid", $pid);

my $old = held();

ok(connects(8081), 'before the reload');

conf($t, '');
kill 'HUP', $pid;

ok(refused(8081), 'reload, port taken away');
ok(refused(8082), 'reload, reuseport port taken away');
ok(refused("$d/http.sock"), 'reload, unix socket taken away');
ok(connects(8080), 'reload, port that stays');
like(done($old), qr/ 200 .*ok$/s, 'reload, old request goes on');

my $s = held();

ok(connects(8083), 'stream before the quit');
ok(connects("$d/stream.sock"), 'stream unix socket before the quit');

kill 'QUIT', $pid;

ok(refused(8080), 'quit, http');
ok(refused(8083), 'quit, stream');
ok(refused(8084), 'quit, mail');
ok(refused("$d/stream.sock"), 'quit, unix socket');
ok(-e "$d/nginx.pid", 'quit, old request still held');
like(done($s), qr/ 200 .*ok$/s, 'quit, old request goes on');

my $exited;
for (1 .. 50) {
	$exited = waitpid($pid, WNOHANG) == $pid;
	last if $exited;
	sleep 0.1;
}

if (!$exited) {
	kill 'KILL', $pid;
	waitpid($pid, 0);
}

ok($exited, 'quit, exits after the request');
ok(!-e "$d/stream.sock", 'quit, unix socket removed');

sub conf {
	my ($t, $listen) = @_;
	$t->write_file_expand('nginx.conf', <<'END' =~ s/LISTEN\n/$listen/r);

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
LISTEN
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8090;
        }
    }
}

stream {
    server {
        listen  127.0.0.1:8083;
        listen  unix:%%TESTDIR%%/stream.sock;
        return  ok;
    }
}

mail {
    auth_http  http://127.0.0.1:8090/;

    server {
        listen    127.0.0.1:8084;
        protocol  imap;
    }
}

END
}

sub held {
	my $s = http_get('/', start => 1);
	my $up = IO::Select->new($backend)->can_read(5) && $backend->accept()
		or die "No request at the backend\n";
	return [$s, $up];
}

sub done {
	my ($s, $up) = @{$_[0]};
	sysread($up, my $asked, 4096);
	syswrite($up, "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
	$up->close();
	my $got = '';
	while (IO::Select->new($s)->can_read(5)) {
		sysread($s, $got, 4096, length $got) or last;
	}
	return $got;
}

sub connects {
	my ($to) = @_;
	return $to =~ /^\d+$/
		? IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($to))
		: IO::Socket::UNIX->new(Peer => $to);
}

sub refused {
	my ($to) = @_;
	for (1 .. 20) {
		return 1 if !connects($to);
		sleep 0.1;
	}
	return 0;
}
