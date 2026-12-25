#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail smtp http rewrite/)->plan(7)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    timeout    10s;
    xclient    on;

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        smtp_auth  plain;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /auth {
            add_header  Auth-Status OK;
            add_header  Auth-Server 127.0.0.1;
            add_header  Auth-Port   %%PORT_8026%%;
            return 204;
        }
    }
}

EOC

my $backend = IO::Socket::INET->new(Proto => 'tcp', Listen => 5,
	LocalAddr => '127.0.0.1:' . port(8026), ReuseAddr => 1)
	or die "Can't listen: $!\n";

$t->run();

is(login($backend, 'user@example.com'), 'user@example.com', 'plain');
is(login($backend, 'a+b'), 'a+2Bb', 'plus');
is(login($backend, 'a=b'), 'a+3Db', 'equals sign');
is(login($backend, 'a b'), 'a+20b', 'space');
is(login($backend, 'a%20b'), 'a%20b', 'percent sign');
is(login($backend, "a\xe9b"), 'a+E9b', 'byte above 0x7f');
is(login($backend, 'a+b=c d%20'), 'a+2Bb+3Dc+20d%20', 'all in one');

sub login {
	my ($backend, $user) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8025))
		or die "Can't connect to smtp: $!\n";
	line($s);
	$s->syswrite('AUTH PLAIN ' . encode_base64("\0$user\0pass", '') . "\r\n");

	IO::Select->new($backend)->can_read(5) or return 'no connection';
	my $up = $backend->accept();
	$up->syswrite("220 ready\r\n");
	line($up);
	$up->syswrite("250 ok\r\n");

	my $line = line($up);
	return $line =~ /^XCLIENT ADDR=\S+ LOGIN=(.*) NAME=\S+$/ ? $1 : $line;
}

sub line {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/) {
		IO::Select->new($s)->can_read(5) or return "$line timeout";
		$s->sysread($line, 1, length $line) or return "${line}closed";
	}
	$line =~ s/\r\n$//;
	return $line;
}
