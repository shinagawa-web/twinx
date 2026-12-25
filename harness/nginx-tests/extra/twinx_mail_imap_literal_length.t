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
my @bad = ('{abc}', '{-1}', '{4x}', '{++', '{4', '{4}x', "{4\r}",
	'{99999999999999999999999}');

my $t = Test::Nginx->new()->has(qw/mail imap/)->plan(2 * @bad + 13)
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

EOF

$t->run();

for my $length (@bad) {
	my $s = connected();
	(my $name = $length) =~ s/\r/\\r/;

	is(ask($s, "a1 LOGIN $length"), "a1 BAD invalid command$n", $name);
	is(ask($s, 'a2 NOOP'), "a2 OK completed$n", "$name open");
}

my $s = connected();

is(ask($s, 'a1 LOGIN {}'), "+ OK$n", 'empty length');
is(ask($s, 'a2 NOOP'), "a1 BAD invalid command$n", 'empty length is zero');
is(ask($s, 'a3 NOOP'), "a3 OK completed$n", 'empty length open');

$s = connected();

is(ask($s, 'a1 LOGIN {9000}'), "+ OK$n", 'large length');
is(ask($s, 'x' x 5000), "a1 BAD invalid command$n", 'longer than the buffer');
ok(!defined $s->read(), 'closed after the buffer');

$s = connected();

is(ask($s, 'a1 LOGIN {abc+}'), "a1 BAD invalid command$n",
	'non-synchronizing');
ok(!defined $s->read(), 'closed after non-synchronizing');

$s = connected();

for my $i (1 .. 4) {
	is(ask($s, "a$i LOGIN {abc}"), "a$i BAD invalid command$n",
		"invalid $i");
}

ask($s, 'a5 LOGIN {abc}');
ok(!defined $s->read(), 'closed after too many invalid commands');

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
