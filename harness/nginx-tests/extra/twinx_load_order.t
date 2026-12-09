#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http limit_req/)->plan(4);

$t->write_file_expand('later.conf', <<'END');

%%TEST_GLOBALS%%

error_log /nonexistent/twinx-load-order/e.log;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    load_order_unknown;
}
END

$t->write_file_expand('zone.conf', <<'END');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone $uri zone=huge:1000000000m rate=1r/s;
    access_log /nonexistent/twinx-load-order/a.log;
}
END

$t->write_file('error.log', '');

my $d = $t->testdir();

my ($code, $out, $err) = nginx('-c', 'later.conf', '-t');
like($err, qr/\[emerg\] unknown directive "load_order_unknown" in \Q$d\E\/later\.conf:\d+$/m,
	'a later reading error wins over a log file');
unlike($err, qr/open\(\) "\/nonexistent/, 'the log file is not opened');

($code, $out, $err) = nginx('-c', 'zone.conf', '-t');
like($err, qr/\[emerg\] open\(\) "\/nonexistent\/twinx-load-order\/a\.log" failed/m,
	'a log file opens before a shared memory zone');
unlike($err, qr/mmap/, 'the zone is not mapped');

sub nginx {
	my (@args) = @_;

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', "$d/out";
		open STDERR, '>', "$d/err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-e', 'signal.log', @args)
			or POSIX::_exit(127);
	}

	for (1 .. 500) {
		if (waitpid($pid, WNOHANG) == $pid) {
			return ($? >> 8, map {
				open my $fh, '<', "$d/$_" or die "Can't open $d/$_: $!";
				local $/;
				scalar(<$fh>) // "";
			} qw/out err/);
		}
		select undef, undef, undef, 0.01;
	}

	kill 'KILL', $pid;
	waitpid($pid, 0);
	return (-1, '', '');
}
