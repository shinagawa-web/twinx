#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ CRLF SOL_SOCKET SO_RCVBUF /;
use Time::HiRes qw/ time sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail imap pop3 smtp/)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/;
    error_log  %%TESTDIR%%/mail.log info;
    timeout    1s;

    server {
        listen    127.0.0.1:8143 sndbuf=4k;
        protocol  imap;
    }

    server {
        listen    127.0.0.1:8110 sndbuf=4k;
        protocol  pop3;
    }

    server {
        listen    127.0.0.1:8025 sndbuf=4k;
        protocol  smtp;
    }
}

EOC

$t->run()->plan(6);

my %say = (8143 => 'a12 CAPABILITY', 8110 => 'CAPA  ', 8025 => 'EHLO localhost');
my $start = time();
my (%s, %took);
my $timed = 'client timed out \(110: Connection timed out\) while '
	. 'in auth state, client: 127.0.0.1';

for my $port (sort keys %say) {
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port),
		Sockopts => [[SO_RCVBUF, 4096]])
		or die "Can't connect: $!\n";
	$s->blocking(0);
	$s{$port} = $s;
	my $all = ($say{$port} . CRLF) x 10000;
	while (length $all) {
		my $n = $s->syswrite($all) or last;
		substr($all, 0, $n) = '';
	}
}

while (time() - $start < 4 && keys %took < keys %s) {
	my $log = $t->read_file('mail.log');
	for my $port (grep { !$took{$_} } keys %s) {
		my $listen = port($port);
		$took{$port} = time() - $start
			if $log =~ /\[info\] .*\*\d+ ${timed}, server: 127.0.0.1:$listen$/m;
	}
	sleep(0.05);
}

for my $port (sort keys %s) {
	my $took = $took{$port} || 'never';
	ok($took ne 'never' && $took > 0.9 && $took < 2.5, "$say{$port}, timed out")
		or diag("took $took");
	$s{$port}->syswrite('x' . CRLF);
	sleep(0.05);
	ok(!defined $s{$port}->syswrite('x' . CRLF) && !$!{EAGAIN},
		"$say{$port}, closed");
}
