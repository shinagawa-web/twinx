#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

$t->write_file('error.log', '');
mkdir $t->testdir() . '/logs';
$t->write_file_expand('temp.conf', "%%TEST_GLOBALS_HTTP%%\n");

my @cases = (
	["index a /b;\nindex c;", ''],
	["index /b;\nindex c;", ''],
	["index a /b;\nindex /c;\nindex d;", ''],
	["index a /b c;\nindex d;", '4'],
	["index a /b c;\nindex /d e;", '4 5'],
	["index /a /b c;\nindex d;\nindex /e /f g;", '4 4 6 6'],
	["index c;\nindex a /b;", ''],
	["location / {\nindex /a b;\nindex c;\n}", '5'],
);

$t->plan(scalar @cases);

for my $case (@cases) {
	my ($conf, $want) = @$case;
	(my $name = $conf) =~ s/\n/ /g;
	is(warned($t, $conf), $want, $name);
}

sub warned {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', "events { }\nhttp { include temp.conf;\n"
		. "server { listen 127.0.0.1:8080;\n$conf\n} }\n");

	my $out = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -g 'pid nginx.pid;' -t 2>&1`;
	return "failed: $out" if $?;

	my @lines = $out =~ /\[warn\] .*only the last index in "index" directive should be absolute in \S+test\.conf:(\d+)$/mg;
	return join ' ', @lines;
}

###############################################################################
