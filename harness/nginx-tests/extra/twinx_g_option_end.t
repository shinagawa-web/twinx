#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->plan(9);

$t->write_file('test.conf', "pid nginx.pid;\nevents { }\n");
$t->write_file('open.conf', "events {\n");

my $d = $t->testdir();
my $end = 'unexpected end of parameter, expecting ";" in command line';
my $block = 'block directives are not supported in -g option in command line';

is(refused($t, 'daemon off'), $end, 'no semicolon');
is(refused($t, "daemon off\n"), $end, 'no semicolon, new line');
is(refused($t, 'daemon off; env "A'), $end, 'open double quote');
is(refused($t, "env 'A;"), $end, 'open single quote');
is(refused($t, 'events {'), $block, 'open block');
is(refused($t, 'events { }'), $block, 'closed block');
is(refused($t, '{'), 'unexpected "{" in command line', 'block without a name');
is(refused($t, 'daemon off;'), '', 'semicolon');
is(refused($t, 'include open.conf;'),
	"unexpected end of file, expecting \"}\" in $d/open.conf:2",
	'open block in an included file');

sub refused {
	my ($t, $given) = @_;
	my $d = $t->testdir();

	open my $out, '-|', 'sh', '-c', 'exec "$@" 2>&1', 'sh',
		$Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
		'-e', 'error.log', '-t', '-q', '-g', $given or die "Can't run: $!";
	local $/;
	my $said = <$out> // '';
	close $out;

	return $said =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : '';
}
