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

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp/)->plan(14)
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
    }

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        smtp_auth  plain login cram-md5 external;
    }
}

EOF_CONF

$t->run();

my $long = 'x' x 4096;
my $pop3 = '-ERR invalid command|closed';
my $imap = 'a1 BAD invalid command|closed';
my $smtp = '500 5.5.1 Invalid command|closed';

is(says(8110, substr("USER $long", 0, 4096)), $pop3, 'pop3 command');
is(says(8110, "AUTH PLAIN\r\n", $long), $pop3, 'pop3 plain');
is(says(8110, "AUTH LOGIN\r\n", $long), $pop3, 'pop3 login user name');
is(says(8110, "AUTH LOGIN dXNlcg==\r\n", $long), $pop3, 'pop3 login password');
is(says(8110, "AUTH CRAM-MD5\r\n", $long), $pop3, 'pop3 cram-md5');
is(says(8110, "AUTH EXTERNAL\r\n", $long), $pop3, 'pop3 external');

is(says(8143, "a1 AUTHENTICATE PLAIN\r\n", $long), $imap, 'imap plain');
is(says(8143, "a1 AUTHENTICATE LOGIN\r\n", $long), $imap,
	'imap login user name');
is(says(8143, "a1 AUTHENTICATE LOGIN dXNlcg==\r\n", $long), $imap,
	'imap login password');
is(says(8143, "a1 AUTHENTICATE CRAM-MD5\r\n", $long), $imap, 'imap cram-md5');

is(says(8025, "AUTH PLAIN\r\n", $long), $smtp, 'smtp plain');
is(says(8025, "AUTH LOGIN\r\n", $long), $smtp, 'smtp login user name');
is(says(8025, "AUTH LOGIN dXNlcg==\r\n", $long), $smtp, 'smtp login password');
is(says(8025, "AUTH CRAM-MD5\r\n", $long), $smtp, 'smtp cram-md5');

sub says {
	my ($port, @lines) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to mail: $!\n";
	line($s);
	my $last = pop @lines;
	for (@lines) {
		$s->syswrite($_);
		line($s);
	}
	$s->syswrite($last);
	return join '|', map { line($s) } 1 .. 2;
}

sub line {
	my ($s) = @_;
	my $line = '';
	while ($line !~ /\n/) {
		IO::Select->new($s)->can_read(5) or return "${line}timeout";
		$s->sysread($line, 1, length $line) or return "${line}closed";
	}
	$line =~ s/\r\n$//;
	return $line;
}
