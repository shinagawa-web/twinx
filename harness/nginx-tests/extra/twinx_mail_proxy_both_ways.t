#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use POSIX ();
use Socket qw/ SOL_SOCKET SO_RCVBUF SO_SNDBUF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $size = 3 * 1024 * 1024;

my $t = Test::Nginx->new()->has(qw/mail pop3/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http      http://127.0.0.1:8080/auth;
    error_log      %%TESTDIR%%/mail.log info;
    timeout        15s;
    proxy_timeout  15s;

    server {
        listen    127.0.0.1:8110 sndbuf=32k rcvbuf=32k;
        protocol  pop3;
    }
}

EOF

$t->run_daemon(\&auth, port(8080), port(8111));
$t->run_daemon(\&backend, port(8111));
$t->waitforsocket('127.0.0.1:' . port($_)) for 8080, 8111;
$t->run()->plan(3);

my ($sent, $answer) = both();

is($sent, $size, 'sent while the answer is not read');
is($answer, "$size, backend got $size", 'both directions finish');

$t->stop();

like($t->read_file('mail.log'), qr/proxied session done/, 'session done');

sub both {
	my ($sent, $got, $tail) = (0, 0, '');
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(10);
		my $s = IO::Socket::INET->new(Proto => 'tcp') or die;
		small($s);
		$s->connect(port(8110), Socket::inet_aton('127.0.0.1')) or die;
		for my $line ('USER u', 'PASS p', 'RETR 1') {
			get_line($s);
			$s->syswrite("$line\r\n");
		}
		get_line($s);

		my $data = 'x' x $size;
		while ($sent < $size) {
			$sent += $s->syswrite($data, 16384, $sent) // last;
		}
		while (my $n = $s->sysread(my $buf, 16384)) {
			$got += $buf =~ tr/a//;
			$tail .= $1 if $buf =~ /([^a]+)$/;
		}
	};
	alarm(0);
	return ($sent, "$got, backend got $tail");
}

sub small {
	my ($s) = @_;
	setsockopt($s, SOL_SOCKET, $_, 16384) or die for SO_RCVBUF, SO_SNDBUF;
}

sub get_line {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/) { $s->sysread($line, 1, length $line) or last }
	return $line;
}

sub listener {
	my ($port) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port", Listen => 128, Reuse => 1)
		|| die "Can't listen: $!\n";
	small($s);
	return $s;
}

sub auth {
	my ($port, $to) = @_;
	my $server = listener($port);
	while (my $c = $server->accept()) {
		my $head = '';
		while ($head !~ /\r\n\r\n/) {
			$c->sysread($head, 4096, length $head) or last;
		}
		$c->syswrite("HTTP/1.0 200 OK\r\nAuth-Status: OK\r\n"
			. "Auth-Server: 127.0.0.1\r\nAuth-Port: $to\r\n\r\n");
		close $c;
	}
}

sub backend {
	my ($port) = @_;
	my $server = listener($port);
	while (my $c = $server->accept()) {
		serve($c);
		close $c;
	}
}

sub serve {
	my ($c) = @_;
	$c->syswrite("+OK ready\r\n");
	while ((my $line = get_line($c)) ne '') {
		$c->syswrite("+OK\r\n");
		last if $line =~ /^RETR/;
	}

	my $pid = fork() // return;
	if (!$pid) {
		my ($data, $sent) = ('a' x $size, 0);
		while ($sent < $size) {
			$sent += $c->syswrite($data, 16384, $sent) // last;
		}
		POSIX::_exit(0);
	}

	my $got = 0;
	while ($got < $size) {
		$got += $c->sysread(my $buf, 16384) || last;
	}
	waitpid($pid, 0);
	$c->syswrite($got);
}
