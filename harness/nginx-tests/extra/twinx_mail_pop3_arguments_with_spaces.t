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

my $t = Test::Nginx->new()->has(qw/mail pop3 http/)->plan(11)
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
        pop3_auth  plain apop;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  mail  '$http_auth_method|$http_auth_user|$http_auth_pass|';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /auth {
            access_log  %%TESTDIR%%/auth.log mail;
            add_header  Auth-Status OK;
            add_header  Auth-Server 127.0.0.1;
            add_header  Auth-Port %%PORT_8111%%;
            return 204;
        }
    }
}

EOC

$t->run_daemon(\&backend, $t->testdir(), port(8111));
$t->run()->waitforsocket('127.0.0.1:' . port(8111));

my $invalid = '-ERR invalid command';

is(login('USER us er', 'PASS pa ss'), '+OK|+OK in', 'space inside');
is(login('USER user ', 'PASS pass '), '+OK|+OK in', 'space at the end');
is(login('USER   a  b  ', 'pass   c  d  '), '+OK|+OK in', 'several spaces');
is(login('USER user', 'PASS pass'), '+OK|+OK in', 'no space');

my $s = client();
is(says($s, 'USER'), $invalid, 'USER without argument');
is(says($s, 'USER   '), $invalid, 'USER with spaces only');
is(says($s, 'USER us er') . '|' . says($s, 'PASS   '), "+OK|$invalid",
	'PASS with spaces only');
is(says($s, 'APOP a b c'), $invalid, 'APOP with three arguments');
is(says($s, 'APOP  a  b '), '-ERR internal server error',
	'APOP with spaces around arguments');

is($t->read_file('auth.log'), <<'EOF', 'auth server');
plain|us%20er|pa%20ss|
plain|user%20|pass%20|
plain|a%20%20b%20%20|c%20%20d%20%20|
plain|user|pass|
apop|a|b|
EOF

is($t->read_file('backend.log'), <<'EOF', 'backend');
USER us er|
PASS pa ss|
USER user |
PASS pass |
USER a  b  |
PASS c  d  |
USER user|
PASS pass|
EOF

sub login {
	my ($user, $pass) = @_;
	my $s = client();
	return says($s, $user) . '|' . says($s, $pass);
}

sub client {
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8110))
		or die "Can't connect to pop3: $!\n";
	line($s);
	return $s;
}

sub says {
	my ($s, $text) = @_;
	$s->syswrite("$text\r\n");
	return line($s);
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

sub backend {
	my ($dir, $port) = @_;
	my $server = IO::Socket::INET->new(Proto => 'tcp', Listen => 5,
		LocalAddr => "127.0.0.1:$port", ReuseAddr => 1)
		or die "Can't create listening socket: $!\n";

	while (my $c = $server->accept()) {
		$c->syswrite("+OK ready\r\n");
		while ((my $got = line($c)) =~ /^(USER|PASS) /) {
			open my $log, '>>', "$dir/backend.log" or die;
			print $log "$got|\n";
			close $log;
			$c->syswrite($1 eq 'PASS' ? "+OK in\r\n" : "+OK\r\n");
		}
		close $c;
	}
}
