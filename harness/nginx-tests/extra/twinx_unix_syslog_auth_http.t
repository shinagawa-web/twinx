#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::UNIX;
use Socket qw/ SOCK_DGRAM SOCK_STREAM CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/http mail imap/)->plan(5)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  short  "$request_uri $status";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /t {
            access_log  syslog:server=unix:%%TESTDIR%%/log.sock,tag=acc short;
            return      200 "ok\n";
        }
    }
}

mail {
    auth_http  unix:%%TESTDIR%%/auth.sock:/mail/auth;
    error_log  syslog:server=unix:%%TESTDIR%%/err.sock,tag=mailerr info;

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
    }
}

EOF

my $d = $t->testdir();

my $log = receiver("$d/log.sock");
my $err = receiver("$d/err.sock");

$t->run_daemon(\&auth_daemon, "$d/auth.sock", "$d/asks");
$t->run();
$t->waitforfile("$d/auth.sock");

like(http_get('/t'), qr/^ok$/m, 'access log to a unix syslog socket');
like(join("\n", got($log)), qr/^<190>\w{3} [ \d]\d \d\d:\d\d:\d\d \S+ acc: \/t 200$/m,
	'datagram on the unix socket');

my $s = IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8143))
	or die "Can't connect to imap: $!\n";
line($s);
$s->syswrite('a01 LOGIN user secret' . CRLF);
like(line($s), qr/^a01 NO denied/, 'auth_http on a unix socket');
close $s;

my $asks = $t->read_file('asks');
like($asks, qr/^GET \/mail\/auth HTTP\/1\.0\r\nHost: localhost\r\n/, 'auth_http request');

like(join("\n", got($err)), qr/mailerr: .*client login failed: "denied"/,
	'error log to a unix syslog socket');

sub receiver {
	my ($path) = @_;
	my $socket = IO::Socket::UNIX->new(Type => SOCK_DGRAM, Local => $path)
		or die "Can't bind $path: $!\n";
	return $socket;
}

sub got {
	my ($socket) = @_;
	my @got;
	my $select = IO::Select->new($socket);
	while ($select->can_read(@got ? 0.3 : 3)) {
		my $datagram;
		$socket->recv($datagram, 65536);
		push @got, $datagram;
	}
	return @got;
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
	my ($path, $file) = @_;

	my $server = IO::Socket::UNIX->new(Type => SOCK_STREAM, Local => $path,
		Listen => 16)
		or die "Can't create listening socket: $!\n";

	open my $asks, '>>', $file or die "Can't open $file: $!\n";
	$asks->autoflush(1);

	while (my $c = $server->accept()) {
		my $request = '';
		while ($request !~ /\r\n\r\n/) {
			$c->sysread($request, 4096, length $request) or last;
		}
		print $asks $request;
		$c->syswrite(join CRLF, 'HTTP/1.0 200 OK', 'Auth-Status: denied',
			'', '');
		close $c;
	}
}
