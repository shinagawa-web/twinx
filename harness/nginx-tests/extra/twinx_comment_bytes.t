#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->plan(8);

my $d = $t->testdir();

my %comments = (
	'Shift_JIS' => "# \x90\xdd\x92\xe8\x95\x5c",
	'EUC-JP' => "# \xc0\xdf\xc4\xea { ; \"",
	'Latin-1' => "# r\xe9glages '",
);
my $all = join '', map { "$comments{$_}\n" } sort keys %comments;

$t->write_file('error.log', '');
$t->write_file('included.conf',
	"${all}worker_connections 64; $comments{'Shift_JIS'}\n"
	. "multi_accept on; $comments{'Latin-1'}\n$comments{'Shift_JIS'}");
$t->write_file_expand('nginx.conf',
	"${all}%%TEST_GLOBALS%%\ndaemon off; $comments{'Shift_JIS'}\n"
	. "events { $comments{'EUC-JP'}\n    include included.conf;\n}\n$all");

my ($out, $status) = run_nginx('nginx.conf', '-t', '2>&1');
is($status, 0, 'configuration accepted');
like($out, qr/test is successful/, 'test is successful');

($out, $status) = run_nginx('nginx.conf', '-T', '2>/dev/null');
is($status, 0, 'configuration printed');
is(unpack('H*', $out), unpack('H*', join '',
	map { "# configuration file $d/$_:\n" . $t->read_file($_) . "\n" }
	qw/nginx.conf included.conf/), 'bytes of the files printed unchanged');

for my $name (sort keys %comments) {
	$t->write_file('bad.conf', "$comments{$name}\nunknown_directive;\n");
	($out) = run_nginx('bad.conf', '-t', '2>&1');
	like($out, qr/unknown directive "unknown_directive" in \Q$d\E\/bad\.conf:2$/m,
		"$name, directive on the next line read");
}

$t->write_file('bad_included.conf',
	"$comments{'Shift_JIS'}\nunknown_directive;\n");
$t->write_file('bad.conf', "${all}include bad_included.conf;\n");
($out) = run_nginx('bad.conf', '-t', '2>&1');
like($out, qr/unknown directive "unknown_directive" in \Q$d\E\/bad_included\.conf:2$/m,
	'included file, directive on the next line read');

sub run_nginx {
	my ($conf, $option, $stderr) = @_;
	my $said = `$Test::Nginx::NGINX $option -p $d/ -c $conf -e error.log $stderr`;
	return ($said, $?);
}
