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

my $t = Test::Nginx->new()->has(qw/mail smtp http/)->plan(20)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/auth;
    timeout    10s;
    server_name  mx;

    server {
        listen     127.0.0.1:8025;
        protocol   smtp;
        smtp_auth  none;
    }

    server {
        listen     127.0.0.1:8026;
        protocol   smtp;
        smtp_auth  login plain;
        max_errors  2;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  mail  '$http_auth_smtp_helo|$http_auth_smtp_from|'
                      '$http_auth_smtp_to|$http_auth_user';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /auth {
            access_log  %%TESTDIR%%/auth.log mail;
            add_header  Auth-Status refused;
            add_header  Auth-Wait 1;
            return 204;
        }
    }
}

EOC

$t->run();

my $invalid = '500 5.5.1 Invalid command';
my $ok = '250 2.0.0 OK';
my $sequence = '503 5.5.1 Bad sequence of commands';

my $s = client(8025);
is(says($s, "HELO a\rb\r\n"), $invalid, 'HELO');
is(says($s, "EHLO a\rb\r\n"), $invalid, 'EHLO');
is(says($s, "HELO good\r\n"), '250 mx', 'HELO after them');
is(says($s, "MAIL FROM:<a\@b>\rX: y\r\n"), $invalid, 'MAIL FROM');
is(says($s, "MAIL FROM:<from\@good>\r\n"), $ok, 'MAIL FROM after it');
is(says($s, "RCPT TO:<a\@b>\rX: y\r\n"), $invalid, 'RCPT TO');
is(says($s, "RCPT TO:<to\@good>\r\n"), '535 5.7.0 refused', 'RCPT TO after it');

is($t->read_file('auth.log'),
	"good|MAIL FROM:<from\@good>|RCPT TO:<to\@good>|\n", 'auth server');

$s = client(8025);
is(says($s, "NOOP\r\r\nHELO good\r\n", 2), "$invalid|250 mx",
	'command in the same packet');
is(says($s, "HELO a\rNOOP\r\nNOOP\r\n", 2), "$invalid|$ok",
	'rest of the line');

my $user = encode_base64('user', '');

$s = client(8026);
is(says($s, "AUTH LOGIN\r\n"), '334 VXNlcm5hbWU6', 'AUTH LOGIN');
is(says($s, "$user\r$user\r\n"), $invalid, 'AUTH LOGIN user name');
is(says($s, "NOOP\r\n"), $ok, 'NOOP after it');
is(says($s, "AUTH PLAIN\r\n\0\rx\r\nNOOP\r\n", 3), "334 |$invalid|closed",
	'max_errors');

$s = client(8025);
is(says($s, "HELO good\r\n"), '250 mx', 'HELO before the order rows');
is(says($s, "RCPT TO:<to\@early>\r\n"), $sequence, 'RCPT TO before MAIL FROM');
is(says($s, "MAIL FROM:<first\@good>\r\n"), $ok, 'MAIL FROM after it');
is(says($s, "MAIL FROM:<second\@bad>\r\n"), $sequence, 'second MAIL FROM');
is(says($s, "RCPT TO:<to\@good>\r\n"), '535 5.7.0 refused',
	'RCPT TO after it');

is((split /\n/, $t->read_file('auth.log'))[1],
	"good|MAIL FROM:<first\@good>|RCPT TO:<to\@good>|",
	'auth server after them');

sub client {
	my ($port) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to smtp: $!\n";
	line($s);
	return $s;
}

sub says {
	my ($s, $text, $lines) = @_;
	$s->syswrite($text);
	return join '|', map { line($s) } 1 .. ($lines || 1);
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
