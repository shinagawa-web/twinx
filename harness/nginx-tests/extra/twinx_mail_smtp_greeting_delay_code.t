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

my $t = Test::Nginx->new()->has(qw/mail smtp/)->plan(2)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http    http://127.0.0.1:8080;
    server_name  mx;

    server {
        listen               127.0.0.1:8025;
        protocol             smtp;
        smtp_greeting_delay  2s;
    }
}

EOC

$t->run();

my $s = IO::Socket::INET->new(Proto => 'tcp',
	PeerAddr => '127.0.0.1:' . port(8025))
	or die "Can't connect to smtp: $!\n";
$s->syswrite("HELO example.com\r\n");

is(line($s), '503 5.5.0 Improper use of SMTP command pipelining',
	'command before greeting');
is(line($s), 'closed', 'connection closed');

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
