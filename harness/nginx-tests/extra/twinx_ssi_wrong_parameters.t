#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/);

$t->write_file_expand('nginx.conf', <<'EOF');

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
        error_log    %%TESTDIR%%/wrong.log error;
    }
}

EOF

my $error = '[an error occurred while processing the directive]';
my $set = '<!--#set var="a" value="1" -->';
my $echo = '<!--#echo var="a" -->';
my $many = join ' ', map { "p$_=\"v\"" } 1 .. 17;

my @pages = (
	['echo VAR', "$set<!--#echo VAR=\"a\" -->", $error,
		'invalid parameter name: "VAR" in "echo"'],
	['echo Default', "$set<!--#echo var=\"a\" Default=\"d\" -->", $error,
		'invalid parameter name: "Default" in "echo"'],
	['echo var twice', "$set<!--#echo var=\"a\" var=\"a\" -->", $error,
		'duplicate "var" parameter in "echo"'],
	['set Value', "$set<!--#set var=\"a\" Value=\"2\" -->$echo", "${error}1",
		'invalid parameter name: "Value" in "set"'],
	['set value twice',
		"$set<!--#set var=\"a\" value=\"2\" value=\"3\" -->$echo",
		"${error}1", 'duplicate "value" parameter in "set"'],
	['include Virtual', '<!--#include Virtual="/i.html" -->', $error,
		'invalid parameter name: "Virtual" in "include"'],
	['include virtual twice',
		'<!--#include virtual="/i.html" virtual="/i.html" -->', $error,
		'duplicate "virtual" parameter in "include"'],
	['include set and stub', '<!--#block name="s" -->s<!--#endblock -->'
		. "$set<!--#include virtual=\"/i.html\" set=\"a\" stub=\"s\" -->$echo",
		"${error}1", '"set" and "stub" cannot be used together'],
	['include file and wait', '<!--#include file="i.html" wait="yes" -->',
		$error, '"wait" cannot be used with file="i.html"'],
	['config Errmsg', '<!--#config Errmsg="E" --><!--#echo -->',
		"$error$error", 'invalid parameter name: "Errmsg" in "config"'],
	['config errmsg twice',
		'<!--#config errmsg="E" errmsg="F" --><!--#echo -->',
		"$error$error", 'duplicate "errmsg" parameter in "config"'],
	['if Expr', '<!--#if Expr="" -->x', "${error}x",
		'invalid parameter name: "Expr" in "if"'],
	['elif Expr', '<!--#if expr="a" -->x<!--#elif Expr="a" -->y<!--#endif -->',
		"x${error}y", 'invalid parameter name: "Expr" in "elif"'],
	['block Name', '<!--#block Name="s" -->x', "${error}x",
		'invalid parameter name: "Name" in "block"'],
	['endblock name', '<!--#block name="s" -->x<!--#endblock name="s" -->y'
		. '<!--#endblock -->z<!--#include virtual="/empty.html" stub="s" -->',
		"${error}zxy", 'invalid parameter name: "name" in "endblock"'],
	['too many', "<!--#echo $many -->", $error,
		'too many SSI command parameters: "echo"'],
	['branch not taken', '<!--#if expr="$arg_n" --><!--#echo VAR="a" -->'
		. '<!--#endif -->', ''],
);

$t->write_file("p$_.html", "($pages[$_][1])") for 0 .. $#pages;
$t->write_file('i.html', 'included');
$t->write_file('empty.html', '');

$t->plan(2 * @pages)->run();

for my $i (0 .. $#pages) {
	my ($name, undef, $expected, $line) = @{$pages[$i]};
	my ($body, @lines) = page($t, "/p$i.html");
	is($body, "($expected)", $name);
	$line = '' unless defined $line;
	is(substr($lines[0] || '', 0, length($line) || 1), $line, "$name, line");
}

sub page {
	my ($t, $uri) = @_;
	my $before = length $t->read_file('wrong.log');
	my ($body) = http_get($uri) =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	my $log = substr($t->read_file('wrong.log'), $before);
	return $body, $log =~ /\[error\] \S+ \*\d+ (.*)/g;
}
