#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use POSIX ();
use Socket qw/ SOL_SOCKET SO_RCVBUF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail mail_ssl pop3 socket_ssl/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    15s;

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    server {
        listen         127.0.0.1:8995 ssl sndbuf=32k;
        protocol       pop3;
        proxy_timeout  20s;
    }

    server {
        listen         127.0.0.1:8996 ssl sndbuf=32k;
        protocol       pop3;
        proxy_timeout  1s;
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->run_daemon(\&auth, port(8080), port(8111));
$t->run_daemon(\&backend, port(8111));
$t->waitforsocket('127.0.0.1:' . port($_)) for 8080, 8111;
$t->run()->plan(2);

my @sizes = map { $_ * 16 * 1024 } 1 .. 40;

is(short(8995, @sizes), '', 'answer sent before close');

short(8996, @sizes);
like($t->read_file('mail.log'), qr/client timed out \(110: .*?\) while proxying/,
	'answer not read, timed out');

sub short {
	my ($port, @want) = @_;
	my (@short, @read);
	for my $want (@want) {
		pipe(my $r, my $w) or die;
		if (!fork()) {
			close $r;
			syswrite $w, answer($port, $want);
			POSIX::_exit(0);
		}
		close $w;
		push @read, [$want, $r];
	}
	for (@read) {
		my ($want, $r) = @$_;
		my $got = <$r> // 'none';
		push @short, "$got of $want" if $got ne $want;
	}
	return join ', ', @short;
}

sub answer {
	my ($port, $want) = @_;
	my $got = 0;
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(15);
		my $s = IO::Socket::INET->new(Proto => 'tcp') or die;
		setsockopt($s, SOL_SOCKET, SO_RCVBUF, 8192) or die;
		$s->connect(port($port), Socket::inet_aton('127.0.0.1')) or die;
		IO::Socket::SSL->start_SSL($s,
			SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE())
			or die;
		for my $line ("USER u$want", 'PASS p', 'RETR 1') {
			get_line($s);
			$s->syswrite("$line\r\n");
		}
		select undef, undef, undef, 3;
		while ($got < $want) {
			my $n = $s->sysread(my $buf, 16384) or last;
			$got += $n;
		}
	};
	alarm(0);
	return $got;
}

sub get_line {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/) { $s->sysread($line, 1, length $line) or last }
	return $line;
}

sub listener {
	my ($port) = @_;
	return IO::Socket::INET->new(Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port", Listen => 128, Reuse => 1)
		|| die "Can't listen: $!\n";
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
	local $SIG{CHLD} = 'IGNORE';
	while (my $c = $server->accept()) {
		if (fork()) { close $c; next }
		serve($c);
		POSIX::_exit(0);
	}
}

sub serve {
	my ($c) = @_;
	my ($want, $sent) = (0, 0);
	$c->syswrite("+OK ready\r\n");
	while ((my $line = get_line($c)) ne '') {
		$want = $1 if $line =~ /^USER u(\d+)/;
		last if $line =~ /^RETR/;
		$c->syswrite("+OK\r\n");
	}
	my $data = 'a' x $want;
	while ($sent < $want) {
		$sent += $c->syswrite($data, 65536, $sent) // return;
	}
	close $c;
}
