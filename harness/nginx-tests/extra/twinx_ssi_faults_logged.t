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
        error_log    %%TESTDIR%%/faults.log error;
    }
}

EOF

my $long = 'c' x 33;
my $value = 'v' x 255;

my @faults = (
	['nosuch', 'invalid SSI command: "nosuch"'],
	['echo NoSuch="x"', 'invalid parameter name: "NoSuch" in "echo" SSI command'],
	['echo', 'mandatory "var" parameter is absent in "echo" SSI command'],
	['set var="a"', 'mandatory "value" parameter is absent in "set" SSI command'],
	['if', 'mandatory "expr" parameter is absent in "if" SSI command'],
	['include wait="yes"', 'no parameter in "include" SSI command'],
	['include virtual="/i" wait="maybe"', 'invalid value "maybe" in the "wait" parameter'],
	['include virtual="/i" file="j"', 'inclusion may be either virtual="/i" or file="j"'],
	['include virtual="/i" stub="s"', '"stub"="s" for "include" not found'],
	['include virtual="/i/../j?k"', 'unsafe URI "/i/../j?k" was detected'],
	['include virtual="/i/%2e./j?k"', 'unsafe URI "/i/../j" was detected'],
	['set var="a" value="$B$"', 'invalid variable name in "$b$"'],
	['set var="a" value="${b"', 'the closing bracket in "b" variable is missing'],
	['if expr="$a ~ b"', 'invalid expression in "$a ~ b"'],
	['else', 'invalid context of SSI command: "else"'],
	['echo var=v', 'unexpected "v" symbol before value of "var" parameter in "echo" SSI command'],
	['echo var "v"', 'unexpected """ symbol after "var" parameter in "echo" SSI command'],
	['echo var="v"x', 'unexpected "x" symbol after "v" value of "var" parameter in "echo" SSI command'],
	['echo -x', 'unexpected "x" symbol in "echo" SSI command'],
	[$long, "the \"$long...\" SSI command is too long"],
	["echo $long=\"v\"", "too long \"$long...\" parameter in \"echo\" SSI command"],
	["echo var=\"${value}w\"", "too long \"${value}w...\" value of \"var\" parameter in \"echo\" SSI command"],
);

$t->write_file("f$_.html", "a<!--#$faults[$_][0] -->b") for 0 .. $#faults;
$t->write_file('unused.html', '<!--# if expr="$arg_n" --><!--# nosuch -->'
	. '<!--# echo --><!--# endif -->ok');
$t->write_file('context.html', '<!--# if expr="a" --><!--# if expr="a" -->'
	. '<!--# else --><!--# else --><!--# endif -->');
$t->write_file('main.html', '<!--# include virtual="/f0.html" -->');

$t->plan(2 * @faults + 6)->run();

my $error = '[an error occurred while processing the directive]';

for my $i (0 .. $#faults) {
	my ($command, $line) = @{$faults[$i]};
	my ($body, @lines) = page($t, "/f$i.html");
	is($body, "a${error}b", "page, $line");
	is("@lines", "$line while sending response to client, client: 127.0.0.1, "
		. "server: localhost, request: \"GET /f$i.html HTTP/1.0\", "
		. 'host: "localhost"', "line, $line");
}

my ($body, @lines) = page($t, '/unused.html');
is($body, 'ok', 'branch not taken');
is(@lines, 0, 'branch not taken, nothing logged');

($body, @lines) = page($t, '/context.html');
is(@lines, 2, 'if in if and second else');
like($lines[0], qr/^the "if" command inside the "if" command while/, 'if in if');
like($lines[1], qr/^invalid context of SSI command: "else" while/, 'second else');

($body, @lines) = page($t, '/main.html');
like("@lines", qr!^invalid SSI command: "nosuch" while .*, subrequest: "/f0.html", host!,
	'subrequest');

sub page {
	my ($t, $uri) = @_;
	my $before = length $t->read_file('faults.log');
	my ($body) = http_get($uri) =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	my $log = substr($t->read_file('faults.log'), $before);
	return $body, $log =~ /\[error\] \S+ \*\d+ (.*)/g;
}
