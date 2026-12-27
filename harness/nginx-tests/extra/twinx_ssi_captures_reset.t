#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(12);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
        ssi          on;
    }
}

EOC

my $first = '<!--# if expr="$arg_x = /(a)(?P<n>b)/" --><!--# endif -->';
my $echo = join ',', map { "<!--# echo var=\"$_\" default=\"-\" -->" }
	qw/0 1 2 n/;

$t->run();

is(page($t, 'first', "$first$echo"), 'ab,a,b,b', 'two groups');
is(page($t, 'fewer', $first . test('= /(c)/') . $echo),
	'c,c,-,b', 'fewer groups');
is(page($t, 'none', $first . test('= /c/') . $echo),
	'c,-,-,b', 'no groups');
is(page($t, 'fails', $first . test('= /(z)/') . $echo),
	'ab,a,b,b', 'failed match');
is(page($t, 'text', $first . test('= c') . $echo),
	'ab,a,b,b', 'comparison with text');
is(page($t, 'negative', $first . test('!= /(c)/') . $echo),
	'c,c,-,b', 'negative match');
is(page($t, 'unset', $first . test('= /(c)|(d)/') . $echo),
	'c,c,-,b', 'last group unset');
is(page($t, 'named', $first . test('= /(?P<n>c)/') . $echo),
	'c,c,-,c', 'named group again');
is(page($t, 'empty', $first . test('= /(?P<n>d)?(c)/') . $echo),
	'c,,c,', 'named group unset');
is(page($t, 'upper', test('= /(?P<N>c)/') . $echo),
	'c,c,-,c', 'named group in upper case');
is(page($t, 'set', '<!--# set var="2" value="s" -->' . $first . $echo
	. test('= /(c)/') . ";$echo"),
	'ab,a,b,b;c,c,s,b', 'variable under a group');
is(page($t, 'lost', $first . '<!--# set var="2" value="s" -->' . $echo
	. test('= /(c)/') . ";$echo"),
	'ab,a,b,b;c,c,-,b', 'group is not set');

sub test {
	my ($expr) = @_;
	return "<!--# if expr=\"\$arg_y $expr\" --><!--# endif -->";
}

sub page {
	my ($t, $name, $text) = @_;
	$t->write_file("$name.html", $text);
	return http_get("/$name.html?x=ab&y=c") =~ /\x0d\x0a\x0d\x0a(.*)\z/s
		? $1 : undef;
}
