#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp/)->plan(6)
	->write_file_expand('nginx.conf', <<'EOF_CONF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http   http://127.0.0.1:8080/auth;
    timeout     10s;
    max_errors  2;

    server {
        listen     127.0.0.1:8110;
        protocol   pop3;
        pop3_auth  plain;
    }

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        smtp_auth  plain login;
    }
}

EOF_CONF

$t->run();

logged($t, 'pop3', 8110, '', "FOO\r\n", "FOO\r\n");
logged($t, 'pop3 after USER', 8110, ', login: "user"',
	"USER user\r\n", "FOO\r\n", "FOO\r\n");
logged($t, 'imap', 8143, '', "a1 FOO\r\n", "a2 FOO\r\n");
logged($t, 'imap literal', 8143, '', "a1 FOO\r\n", "a2 LOGIN {abc}\r\n");
logged($t, 'smtp', 8025, '', "FOO\r\n", "FOO\r\n");
logged($t, 'smtp after EHLO', 8025, '', "EHLO a\r\n", "FOO\r\n", "FOO\r\n");

sub logged {
	my ($t, $name, $port, $login, @lines) = @_;
	my $from = length $t->read_file('error.log');
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to mail: $!\n";
	answer($s);
	for (@lines) {
		$s->syswrite($_);
		answer($s, /^EHLO/ ? qr/^250 .*\n/m : ());
	}
	answer($s);
	my $log = substr $t->read_file('error.log'), $from;
	my ($number) = $log =~ /\*(\d+) client \S+ connected to/;
	$number = 'none' unless defined $number;
	my ($got) = $log =~ /(\[\w+\] \d+#\d+: .*too many invalid.*)/;
	$got = '' unless defined $got;
	$got =~ s/\d+#\d+/PID/;
	is($got, "[info] PID: *$number client sent too many invalid commands"
		. ' while in auth state, client: 127.0.0.1, server: 127.0.0.1:'
		. port($port) . $login, $name);
}

sub answer {
	my ($s, $end) = @_;
	$end = qr/\n/ unless $end;
	my $line = '';
	while ($line !~ $end) {
		IO::Select->new($s)->can_read(5) or return "${line}timeout";
		$s->sysread($line, 1, length $line) or return "${line}closed";
	}
	return $line;
}
