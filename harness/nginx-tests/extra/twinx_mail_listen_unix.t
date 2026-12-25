#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use IO::Socket::UNIX;
use Socket qw/ CRLF SOCK_STREAM /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap smtp unix/)->plan(17);
my $d = $t->testdir();

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    10s;

    server {
        listen     unix:%%TESTDIR%%/imap.sock;
        protocol   imap;
    }

    server {
        listen     unix:%%TESTDIR%%/smtp.sock;
        protocol   smtp;
        smtp_auth  none;
        proxy_protocol  on;
        resolver   127.0.0.1:%%PORT_8980_UDP%%;
    }

    server {
        listen     unix:%%TESTDIR%%/real.sock proxy_protocol;
        protocol   imap;
        set_real_ip_from  unix:;
    }
}

EOF

$t->run_daemon(\&auth_daemon, port(8080), port(8144), port(8026), "$d/asks");
$t->run_daemon(\&backend_daemon, port(8144), '* OK ready', "$d/imap");
$t->run_daemon(\&backend_daemon, port(8026), '220 ready', "$d/smtp");
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8080, 8144, 8026;

my $s = connects("$d/imap.sock");
like(line($s), qr/^\* OK /, 'imap greeting');
like(says($s, 'a01 LOGIN u1 secret'), qr/^a01 OK/, 'imap login');
like(says($s, 'a02 NOOP'), qr/^a02 OK/, 'imap proxied');
close $s;

$s = connects("$d/smtp.sock");
like(line($s), qr/^220 /, 'smtp greeting');
says($s, 'HELO example.com');
says($s, 'MAIL FROM:<a@example.com>');
like(says($s, 'RCPT TO:<b@example.com>'), qr/^250 /, 'smtp proxied');
close $s;

$s = connects("$d/real.sock");
$s->syswrite('PROXY TCP4 192.0.2.1 192.0.2.2 1234 5678' . CRLF);
line($s);
like(says($s, 'a01 LOGIN u2 secret'), qr/^a01 OK/, 'login after proxy protocol');
close $s;

my $asks = $t->read_file('asks');
like($asks, qr/^imap u1 unix: -$/m, 'imap client address');
like($asks, qr/^smtp - unix: \[TEMPUNAVAIL\]$/m, 'smtp client address');
like($asks, qr/^imap u2 192\.0\.2\.1 -$/m, 'address of the proxy protocol');

my $smtp = $t->read_file('smtp');
like($smtp, qr/^PROXY UNKNOWN\r?$/m, 'proxy protocol to the backend');
like($smtp, qr/^XCLIENT ADDR=unix: NAME=\[TEMPUNAVAIL\]\r?$/m, 'xclient');

my $log = $t->read_file('mail.log');
like($log, qr/\*\d+ client unix: connected to unix:\Q$d\E\/imap\.sock$/m,
	'connection in the log');
like($log, qr/client logged in, client: unix:, server: unix:\Q$d\E\/imap\.sock, login: "u1"/,
	'session in the log');

my $file = (stat "$d/imap.sock")[1];
kill 'HUP', $t->read_file('nginx.pid');

for (1 .. 50) {
	last if $t->read_file('error.log') =~ /exited with code 0|worker process \d+ exited/;
	select undef, undef, undef, 0.1;
}

is((stat "$d/imap.sock")[1], $file, 'socket file kept over a reload');
$s = connects("$d/imap.sock");
like(line($s), qr/^\* OK /, 'greeting after a reload');
close $s;

$t->stop();
ok(!-e "$d/imap.sock", 'imap socket file removed at the end');
ok(!-e "$d/smtp.sock", 'smtp socket file removed at the end');

sub connects {
	my ($path) = @_;
	return IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path)
		|| die "Can't connect to $path: $!\n";
}

sub says {
	my ($s, $text) = @_;
	$s->syswrite($text . CRLF);
	return line($s);
}

sub line {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/ && IO::Select->new($s)->can_read(5)) {
		$s->sysread($line, 1, length $line) or last;
	}
	return $line;
}

sub auth_daemon {
	my ($port, $imap, $smtp, $file) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	while (my $s = $server->accept()) {
		my $request = '';
		while ($request !~ /\r\n\r\n/) {
			$s->sysread($request, 4096, length $request) or last;
		}
		next if $request eq '';

		my ($protocol, $user, $ip, $host) =
			map { $request =~ /^$_: (\S+)\r$/m ? $1 : '-' }
			qw/ Auth-Protocol Auth-User Client-IP Client-Host /;
		open my $asks, '>>', $file or die "Can't open $file: $!\n";
		print $asks "$protocol $user $ip $host\n";
		close $asks;

		$s->syswrite(join CRLF, 'HTTP/1.0 200 OK', 'Auth-Status: OK',
			'Auth-Server: 127.0.0.1',
			'Auth-Port: ' . ($protocol eq 'imap' ? $imap : $smtp), '', '');
		close $s;
	}
}

sub backend_daemon {
	my ($port, $greeting, $file) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	while (my $s = $server->accept()) {
		$s->syswrite($greeting . CRLF);
		while (my $line = <$s>) {
			open my $seen, '>>', $file or die "Can't open $file: $!\n";
			print $seen $line;
			close $seen;
			next if $line =~ /^PROXY /;
			my $reply = $greeting =~ /^220/ ? '250 ok'
				: $line =~ /\{\d+\}\r?$/ ? '+ ok'
				: $line =~ /^secret/ ? 'a01 OK done'
				: $line =~ /^(a\d+) / ? "$1 OK done"
				: next;
			$s->syswrite($reply . CRLF);
		}
		close $s;
	}
}
