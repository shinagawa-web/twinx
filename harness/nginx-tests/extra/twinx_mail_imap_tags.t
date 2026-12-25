#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::IMAP;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $n = CRLF;

my $t = Test::Nginx->new()->has(qw/mail imap http rewrite/)->plan(24)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/mail/auth;

    server {
        listen     127.0.0.1:8143;
        protocol   imap;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /mail/auth {
            add_header Auth-Status OK;
            add_header Auth-Server 127.0.0.1;
            add_header Auth-Port %%PORT_8144%%;
            return 204;
        }
    }
}

EOF

my $seen = $t->testdir() . '/backend.log';
$t->write_file('backend.log', '');
$t->run_daemon(\&backend_daemon, port(8144), $seen);
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8144));

my $bad = "* BAD invalid command$n";
my $login = 'LOGIN test@example.com secret';
my $limit = 'aZ09-._' . 'x' x 25;

my $s = connected();

is(ask($s, 'aZ09-._ NOOP'), "aZ09-._ OK completed$n", 'allowed characters');
is(ask($s, "$limit NOOP"), "$limit OK completed$n", 'at the limit');
is(ask($s, "${limit}x $login"), $bad, 'over the limit');
is(ask($s, "a+1 $login"), $bad, 'plus');
is(ask($s, "\"a 1\" $login"), $bad, 'quoted string');
is(ask($s, "a01 NOOP"), "a01 OK completed$n", 'open after invalid tags');
is(ask($s, "a+1 NOOP${n}a02 NOOP"), $bad, 'pipelined');
is($s->read(), "a02 OK completed$n", 'pipelined next');

$s = connected();

is(ask($s, '{3}'), $bad, 'literal');
is(ask($s, "a01 $login"), "a01 OK login ok$n", 'next line is a command');

$s = connected();

is(ask($s, "{3+}${n}a01 $login"), $bad, 'non-synchronizing literal');
ok(!defined $s->read(), 'closed after a non-synchronizing literal');

$s = connected();

is(ask($s, 'a01'), $bad, 'tag alone');
is(ask($s, 'a01 '), "a01 BAD invalid command$n", 'tag and a space');
is(ask($s, ''), $bad, 'empty line');
is(ask($s, ' NOOP'), " OK completed$n", 'space first');
is(ask($s, "a\r1 NOOP"), $bad, 'CR in a tag');
is(ask($s, "a+1 NOOP"), $bad, 'last invalid command');
ok(!defined $s->read(), 'closed after too many invalid commands');

$s = connected();

is(ask($s, "$limit $login"), "$limit OK login ok$n", 'login at the limit');

$s = connected();

is(ask($s, "aZ09-._ $login"), "aZ09-._ OK login ok$n", 'login');

$s = connected();

is(ask($s, 'a+' . 'x' x 5000), $bad, 'longer than the buffer');
ok(!defined $s->read(), 'closed after the buffer');

is($t->read_file('backend.log'), join('', map { "$_ LOGIN {16}$n" }
	('a01', $limit, 'aZ09-._')), 'commands of the backend');

sub connected {
	my $s = Test::Nginx::IMAP->new();
	$s->read();
	return $s;
}

sub ask {
	my ($s, $line) = @_;
	$s->send($line);
	return $s->read();
}

sub backend_daemon {
	my ($port, $file) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		print $client "* OK ready$n";

		my $command = <$client>;
		next unless defined $command;

		open my $log, '>>', $file or die "Can't open $file: $!\n";
		print $log $command;
		close $log;

		my ($tag) = split / /, $command;
		print $client "+ $n";
		<$client>;
		print $client "+ $n";
		<$client>;
		print $client "$tag OK login ok$n";
	}
}
