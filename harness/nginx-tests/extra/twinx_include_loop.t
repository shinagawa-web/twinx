#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->plan(6);

my $d = $t->testdir();

$t->write_file('error.log', '');
$t->write_file('self.conf', "\ninclude self.conf;\n");
$t->write_file('twice.conf',
	"\ninclude $d/twice.conf;\ninclude $d/twice.conf;\n");
$t->write_file('one.conf', "\n\ninclude two.conf;\n");
$t->write_file('two.conf', "include one.conf;\n");
$t->write_file('good.conf', "include end.conf;\n");
$t->write_file('end.conf', "pid $d/nginx.pid;\nevents { }\n");

looped($d, 'self.conf', qr/self\.conf/, qr/self\.conf:2/);
looped($d, 'twice.conf', qr/twice\.conf/, qr/twice\.conf:2/);

my ($out, $status) = checked($d, 'one.conf');
like($out, qr/\[emerg\] .*open\(\) "\Q$d\E\/(?:one\.conf" failed \(24: Too many open files\) in \Q$d\E\/two\.conf:1|two\.conf" failed \(24: Too many open files\) in \Q$d\E\/one\.conf:3)$/m,
	'two files including each other');

($out, $status) = checked($d, 'good.conf');
like($out, qr/test is successful/, 'include without a loop');

sub looped {
	my ($dir, $file, $opened, $at) = @_;
	my ($said, $code) = checked($dir, $file);
	like($said, qr/\[emerg\] .*open\(\) "\Q$dir\E\/$opened" failed \(24: Too many open files\) in \Q$dir\E\/$at$/m,
		"$file refused");
	isnt($code, 0, "$file exit status");
}

sub checked {
	my ($dir, $file) = @_;
	my $said = `ulimit -n 64; exec $Test::Nginx::NGINX -t -p $dir/ -c $dir/$file -e $dir/error.log 2>&1`;
	return ($said, $?);
}
