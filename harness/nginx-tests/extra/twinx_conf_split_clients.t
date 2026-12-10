#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http rewrite split_clients stream stream_return/)
	->has(qw/stream_split_clients/);
my $f = $t->testdir() . '/test.conf';

$t->write_file('error.log', '');

my $total = 'percent total is greater than 100%';
my $first = 'split_clients $remote_addr $v {';

my @cases = (
	['only *', [$first, '* a;', '}'], 'accepted'],
	['* last', [$first, '50% a;', '* b;', '}'], 'accepted'],
	['* after 100%', [$first, '60% a;', '40% b;', '* c;', '}'], 'accepted'],
	['* twice', [$first, '* a;', '* b;', '}'], 'accepted'],
	['* twice after a share', [$first, '50% a;', '* b;', '* c;', '}'],
		'accepted'],
	['exactly 100%', [$first, '60% a;', '40% b;', '}'], 'accepted'],
	['below 100% without *', [$first, '0.01% a;', '}'], 'accepted'],
	['empty block', [$first, '}'], 'accepted'],
	['more than one value', [$first, '50% a b;', '* c d;', '}'], 'accepted'],

	['* first, then a share', [$first, '* a;', '50% b;', '}'], $total, 4],
	['* first, then the smallest share', [$first, '* a;', '0.01% b;', '}'],
		$total, 4],
	['* in the middle', [$first, '20% a;', '* b;', '30% c;', '}'],
		$total, 5],
	['* twice, then a share', [$first, '* a;', '* b;', '1% c;', '}'],
		$total, 5],
	['a share between two *', [$first, '* a;', '1% b;', '* c;', '}'],
		$total, 5],
	['just over 100%', [$first, '60% a;', '40.01% b;', '}'], $total, 4],
	['over 100%, then *', [$first, '60% a;', '50% b;', '* c;', '}'],
		$total, 5],

	['over 100%, then an invalid percent',
		[$first, '60% a;', '50% b;', 'x% c;', '}'],
		'invalid percent value "x%"', 4],
	['over 100%, then 0%', [$first, '60% a;', '50% b;', '0% c;', '}'],
		'invalid percent value "0%"', 4],
	['a share after *, then an invalid percent',
		[$first, '* a;', '50% b;', '10 c;', '}'],
		'invalid percent value "10"', 4],
	['an invalid percent, then over 100%',
		[$first, 'x% a;', '60% b;', '50% c;', '}'],
		'invalid percent value "x%"', 2],
	['over 100%, then a block',
		[$first, '60% a;', '50% b;', '10% c {', '}', '}'],
		'unexpected "{"', 4],

	['over 100%, then another block with an invalid percent',
		[$first, '60% a;', '50% b;', '}',
			'split_clients $remote_addr $w {', 'x% a;', '}'],
		$total, 4],
	['over 100%, then another block with an invalid name',
		[$first, '60% a;', '50% b;', '}',
			'split_clients $remote_addr w {', '* a;', '}'],
		$total, 4],
	['over 100% with an unknown variable',
		['split_clients $nosuch $v {', '60% a;', '50% b;', '}'], $total, 4],
);

$t->plan(2 * @cases);

for my $block (qw/ http stream /) {
	is(check($t, $block, $_->[1]),
		$_->[3] ? "$_->[2] in $f:" . ($_->[3] + 1) : $_->[2],
		"$block, $_->[0]") for @cases;
}

sub check {
	my ($t, $block, $lines) = @_;
	my $d = $t->testdir();
	my $globals = $block eq 'http'
		? '%%TEST_GLOBALS_HTTP%%' : '%%TEST_GLOBALS_STREAM%%';
	my $return = $block eq 'http' ? 'return 200 $v;' : 'return $v;';

	$t->write_file_expand('test.conf', join("\n", "$block {", @$lines,
		$globals, "server { listen 127.0.0.1:8080; $return }", '}',
		'events { }', '%%TEST_GLOBALS%%', ''));

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $1 if $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m;
	return $err =~ /test is successful/ ? 'accepted' : $err;
}
