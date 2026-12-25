#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use IO::Socket::IP;
use IO::Socket::UNIX;
use Socket qw/ CRLF SOCK_STREAM /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap unix/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    server {
        listen     127.0.0.1:8143;
        protocol   imap;
        auth_http  http://127.0.0.1:8080/auth;
    }

    server {
        listen     127.0.0.1:8144;
        protocol   imap;
        auth_http  LocalHost:%%PORT_8080%%;
    }

    server {
        listen     127.0.0.1:8145;
        protocol   imap;
        auth_http  http://[::1]:%%PORT_8080%%/auth;
    }

    server {
        listen     127.0.0.1:8146;
        protocol   imap;
        auth_http  http://unix:%%TESTDIR%%/auth.sock:/auth;
    }
}

EOF

my $tcp = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalAddr => '127.0.0.1:' . port(8080),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

my $v6 = IO::Socket::IP->new(
	Proto => 'tcp',
	LocalHost => '::1',
	LocalPort => port(8080),
	Listen => 5,
	ReuseAddr => 1
);

my $unix = IO::Socket::UNIX->new(
	Type => SOCK_STREAM,
	Local => $t->testdir() . '/auth.sock',
	Listen => 5
)
	or die "Can't create listening socket: $!\n";

chmod 0777, $t->testdir() . '/auth.sock';

$t->run();

is(host(8143, $tcp), '127.0.0.1', 'address with a port');
is(host(8144, $tcp, $v6), 'LocalHost', 'name with a port');
is(host(8146, $unix), 'localhost', 'unix socket');

SKIP: {
	skip 'no IPv6 on the loopback', 1 unless $v6;
	is(host(8145, $v6), '[::1]', 'IPv6 address with a port');
}

sub host {
	my ($port, @auth) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port)
	)
		or die "Can't connect to nginx: $!\n";

	$s->syswrite('a01 LOGIN user secret' . CRLF);

	my ($auth) = IO::Select->new(grep { $_ } @auth)->can_read(5)
		or return 'no request';
	my $c = $auth->accept();

	my $request = '';
	while ($request !~ /\r\n\r\n/ && IO::Select->new($c)->can_read(5)) {
		$c->sysread($request, 4096, length $request) or last;
	}

	$c->syswrite(join CRLF, 'HTTP/1.0 200 OK', 'Auth-Status: denied', '', '');
	return $request =~ /^Host: (.*?)\r$/m ? $1 : 'no host';
}
