#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use Sys::Hostname;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()->has(qw/mail smtp/)->plan(4)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http    http://127.0.0.1:8080;
    server_name  "";

    server {
        listen       127.0.0.1:8025;
        protocol     smtp;
    }

    server {
        listen       127.0.0.1:8026;
        protocol     smtp;
        server_name  "";
    }
}

EOC

$t->run();

my $name = lc hostname();

foreach (['mail', 8025], ['server', 8026]) {
	my ($level, $port) = @$_;
	my $s = IO::Socket::INET->new(Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port))
		or die "Can't connect to smtp: $!\n";

	is(line($s), "220 $name ESMTP ready", "greeting, empty name in $level");
	$s->syswrite("HELO example.com\r\n");
	is(line($s), "250 $name", "helo, empty name in $level");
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
