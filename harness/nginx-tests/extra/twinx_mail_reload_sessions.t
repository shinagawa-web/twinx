#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap/)->plan(11);

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    timeout    15s;

    server {
        listen    127.0.0.1:8143;
        protocol  imap;
    }
}

EOF

$t->write_file_expand('nginx.conf', $conf);

$t->run_daemon(\&auth, port(8080), port(8144));
$t->run_daemon(\&backend, port(8144));
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8080, 8144;

my $waiting = session();
my $proxied = session();
like(ask($proxied, 'a1 LOGIN user pass'), qr/^a1 OK/, 'login');

(my $second = $conf) =~ s/imap;/imap;\n        imap_capabilities SECOND;/;
$t->write_file_expand('nginx.conf',
	"worker_shutdown_timeout 1s;\n" . $second);
reload($t, 1);

like(ask($waiting, 'a2 CAPABILITY'), qr/a2 OK/, 'before login after reload');
like(ask($proxied, 'a3 NOOP'), qr/^a3 OK/, 'proxied after reload');
is(exits($t), 0, 'old worker waits');

my $new = session();
like(ask($new, 'a4 CAPABILITY'), qr/SECOND/, 'new session in new worker');
like(ask($waiting, 'a5 LOGIN user pass'), qr/^a5 OK/, 'login after reload');

close $waiting;
is(exits($t), 0, 'old worker waits for the last session');
close $proxied;
is(exits($t, 1), 1, 'old worker ends with the last session');

like(ask($new, 'a6 LOGIN user pass'), qr/^a6 OK/, 'login in new worker');
reload($t, 2);
like(ask($new, 'a7 NOOP'), qr/^a7 OK/, 'proxied before shutdown timeout');
is(receive($new), 'EOF', 'proxied closed by shutdown timeout');

sub session {
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8143)
	)
		or die "Can't connect: $!\n";
	receive($s);
	return $s;
}

sub ask {
	my ($s, $command) = @_;
	syswrite $s, "$command\r\n";
	return receive($s);
}

sub receive {
	my ($s) = @_;
	IO::Select->new($s)->can_read(5) or return 'timeout';
	my $n = sysread $s, my $data, 4096;
	return !defined $n ? "error $!" : $n ? $data : 'EOF';
}

sub reload {
	my ($t, $count) = @_;
	kill 'HUP', $t->read_file('nginx.pid') =~ /(\d+)/;
	for (1 .. 100) {
		last if (() = $t->read_file('error.log')
			=~ /gracefully shutting down/g) >= $count;
		select undef, undef, undef, 0.05;
	}
	select undef, undef, undef, 0.3;
}

sub exits {
	my ($t, $wanted) = @_;
	my $count = 0;
	for (1 .. ($wanted ? 100 : 6)) {
		$count = () = $t->read_file('error.log')
			=~ /worker process \d+ exited/g;
		last if $wanted && $count >= $wanted;
		select undef, undef, undef, 0.05;
	}
	return $count;
}

sub listener {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";
	return $server;
}

sub auth {
	my ($port, $backend) = @_;
	my $server = listener($port);
	while (my $c = $server->accept()) {
		my $request = '';
		while ($request !~ /\r\n\r\n/) {
			sysread $c, $request, 4096, length $request or last;
		}
		syswrite $c, "HTTP/1.0 200 OK\r\nAuth-Status: OK\r\n"
			. "Auth-Server: 127.0.0.1\r\nAuth-Port: $backend\r\n\r\n";
		close $c;
	}
}

sub backend {
	my ($port) = @_;
	my $server = listener($port);
	local $SIG{CHLD} = 'IGNORE';
	while (my $c = $server->accept()) {
		next if fork();
		syswrite $c, "* OK ready\r\n";
		my $tag = '';
		while (my $line = <$c>) {
			if ($line =~ /^(\S+) LOGIN/) {
				$tag = $1;
				syswrite $c, "+ go on\r\n";
			} elsif ($line =~ /\{\d+\}\r\n$/) {
				syswrite $c, "+ go on\r\n";
			} elsif ($line =~ /^(\S+) NOOP/) {
				syswrite $c, "$1 OK noop\r\n";
			} else {
				syswrite $c, "$tag OK in\r\n";
			}
		}
		exit 0;
	}
}
