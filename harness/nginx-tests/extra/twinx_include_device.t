#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->plan(5);

my $d = $t->testdir();

$t->write_file('error.log', '');

my ($said, $status) = checked($t, "events { }\ninclude /dev/zero;\n");
like($said, qr/test is successful/, 'include of an endless file');
is($status, 0, 'include of an endless file, exit status');

($said, $status) = checked($t, "events { }\ninclude /dev/zero;\nnosuch;\n");
like($said, qr/\[emerg\] .*unknown directive "nosuch" in \Q$d\E\/a\.conf:3$/m,
	'directive after an endless file');

mkdir("$d/dir");
($said, $status) = checked($t, "events { }\ninclude dir;\n");
like($said, qr/pread\(\) "\Q$d\E\/dir" failed \(21: Is a directory\)$/m,
	'include of a directory');

($said, $status) = tested($d, '/dev/zero');
like($said, qr/\[emerg\] .*no "events" section in configuration$/m,
	'endless file as the main file');

sub checked {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('a.conf', "pid $d/nginx.pid;$conf");

	return tested($d, "$d/a.conf");
}

sub tested {
	my ($d, $file) = @_;
	my $said = `ulimit -v 4000000; timeout -s KILL 5 $Test::Nginx::NGINX -t -p $d/ -c $file -e $d/error.log 2>&1`;
	return ($said, $?);
}
