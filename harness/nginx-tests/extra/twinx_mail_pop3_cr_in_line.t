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

my $t = Test::Nginx->new()->has(qw/mail pop3 http/)->plan(19)
	->write_file_expand('nginx.conf', <<'EOC');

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
        pop3_auth  plain apop cram-md5 external;
    }

    server {
        listen     127.0.0.1:8111;
        protocol   pop3;
        max_errors  2;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  mail  '$http_auth_method|$http_auth_user|$http_auth_pass';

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

my $invalid = '-ERR invalid command';
my $refused = '-ERR refused';
my $user = encode_base64('user', '');
my $plain = encode_base64("\0user\0pass", '');

my $s = client(8110);
is(says($s, "USER a\rb\r\n"), $invalid, 'USER');
is(says($s, "USER good\r\n"), '+OK', 'USER after it');
is(says($s, "PASS a\rb\r\n"), $invalid, 'PASS');
is(says($s, "PASS good\r\n"), $invalid, 'PASS after it');
is(says($s, "USER good\r\nPASS good\r\n", 2), "+OK|$refused",
	'USER and PASS after it');
is(says($s, "APOP a\rb c\r\n"), $invalid, 'APOP name');
is(says($s, "APOP a b\rc\r\n"), $invalid, 'APOP digest');
is(says($s, "APOP good digest\r\n"), $refused, 'APOP after them');

$s = client(8110);
is(says($s, "AUTH PLAIN $plain\r$plain\r\n"), $invalid, 'AUTH PLAIN');
is(says($s, "AUTH PLAIN\r\n$plain\r$plain\r\n", 2), "+ |$invalid",
	'AUTH PLAIN line');

$s = client(8110);
is(says($s, "AUTH LOGIN\r\n$user\r$user\r\nNOOP\r\n", 3),
	"+ VXNlcm5hbWU6|$invalid|+OK", 'AUTH LOGIN user name');
is(says($s, "AUTH LOGIN $user\r\n$user\r$user\r\nNOOP\r\n", 3),
	"+ UGFzc3dvcmQ6|$invalid|+OK", 'AUTH LOGIN password');

$s = client(8110);
is(says($s, "AUTH EXTERNAL\r\n$user\r$user\r\n", 2),
	"+ VXNlcm5hbWU6|$invalid", 'AUTH EXTERNAL line');
like(says($s, "AUTH CRAM-MD5\r\n$user\r$user\r\n", 2),
	qr/^\+ \S+\|\Q$invalid\E$/, 'AUTH CRAM-MD5 line');

$s = client(8110);
is(says($s, "NOOP\r\r\nNOOP\r\n", 2), "$invalid|+OK",
	'command in the same packet');
is(says($s, "USER a\rNOOP\r\nNOOP\r\n", 2), "$invalid|+OK",
	'rest of the line');

$s = client(8111);
is(says($s, "USER a\rb\r\nAUTH PLAIN\r\n$plain\r\r\nNOOP\r\n", 4),
	"$invalid|+ |$invalid|closed", 'max_errors');
$s = client(8111);
is(says($s, "USER a\rb\r\nUSER a\rb\r\nNOOP\r\n", 3),
	"$invalid|$invalid|closed", 'max_errors of commands');

is($t->read_file('auth.log'), "plain|good|good\napop|good|digest\n",
	'auth server');

sub client {
	my ($port) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to pop3: $!\n";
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
