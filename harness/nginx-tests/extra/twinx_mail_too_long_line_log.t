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

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp/)->plan(18)
	->write_file_expand('nginx.conf', <<'EOF_CONF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    timeout    10s;

    server {
        listen     127.0.0.1:8110;
        protocol   pop3;
        pop3_auth  plain cram-md5 external;
    }

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
        imap_auth  plain login cram-md5 external;
        imap_client_buffer  256;
    }

    server {
        listen     127.0.0.1:8144;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        smtp_auth  plain login cram-md5 external;
        smtp_client_buffer  256;
    }
}

EOF_CONF

$t->run();

my $user = ', login: "user"';

logged($t, 'pop3 command', 8110, 128, '', "USER ");
logged($t, 'pop3 after USER', 8110, 128, $user, "USER user\r\n", "PASS ");
logged($t, 'pop3 plain', 8110, 128, '', "AUTH PLAIN\r\n", '');
logged($t, 'pop3 login user name', 8110, 128, '', "AUTH LOGIN\r\n", '');
logged($t, 'pop3 login password', 8110, 128, $user,
	"AUTH LOGIN\r\n", "dXNlcg==\r\n", '');
logged($t, 'pop3 cram-md5', 8110, 128, '', "AUTH CRAM-MD5\r\n", '');
logged($t, 'pop3 external', 8110, 128, '', "AUTH EXTERNAL\r\n", '');

logged($t, 'imap command', 8143, 256, '', "a1 LOGIN ");
logged($t, 'imap second command', 8143, 256, '', "a1 NOOP\r\n", "a2 LOGIN ");
logged($t, 'imap plain', 8143, 256, '', "a1 AUTHENTICATE PLAIN\r\n", '');
logged($t, 'imap login password', 8143, 256, $user,
	"a1 AUTHENTICATE LOGIN\r\n", "dXNlcg==\r\n", '');
logged($t, 'imap cut', 8144, 4096, '', "a1 LOGIN ");

logged($t, 'smtp command', 8025, 256, '', "EHLO ");
logged($t, 'smtp second command', 8025, 256, '', "EHLO a\r\n", "MAIL ");
logged($t, 'smtp plain', 8025, 256, '', "AUTH PLAIN\r\n", '');
logged($t, 'smtp login user name', 8025, 256, '', "AUTH LOGIN\r\n", '');
logged($t, 'smtp login password', 8025, 256, $user,
	"AUTH LOGIN dXNlcg==\r\n", '');
logged($t, 'smtp cram-md5', 8025, 256, '', "AUTH CRAM-MD5\r\n", '');

sub logged {
	my ($t, $name, $port, $size, $login, @lines) = @_;
	my $from = length $t->read_file('error.log');
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to mail: $!\n";
	line($s);
	my $last = pop @lines;
	for (@lines) {
		$s->syswrite($_);
		line($s, /^EHLO/ ? qr/^250 .*\n/m : ());
	}
	my $kept = $lines[0] && $lines[0] =~ /AUTHENTICATE/ ? join '', @lines : '';
	$last .= 'x' x ($size - length "$kept$last");
	$s->syswrite($last);
	line($s);
	my $server = '127.0.0.1:' . port($port);
	my $text = "client sent too long command \"$kept$last\""
		. " while in auth state, client: 127.0.0.1, server: $server$login\n";
	my $log = substr $t->read_file('error.log'), $from;
	my ($got) = $log =~ /^(\S+ \S+ \[info\] \d+#\d+: \*\d+ client sent too long .*)/ms;
	$got = '' unless defined $got;
	my ($head) = $got =~ /^(.*?\*\d+ )/s;
	$text = substr($text, 0, 2047 - length $head) . "\n"
		if defined $head && length "$head$text" > 2048;
	$got = substr $got, length($head || ''), length $text;
	is($got, $text, $name);
}

sub line {
	my ($s, $end) = @_;
	$end = qr/\n/ unless $end;
	my $line = '';
	while ($line !~ $end) {
		IO::Select->new($s)->can_read(5) or return "${line}timeout";
		$s->sysread($line, 1, length $line) or return "${line}closed";
	}
	return $line;
}
