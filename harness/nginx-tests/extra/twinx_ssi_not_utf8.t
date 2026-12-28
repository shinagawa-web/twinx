#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi rewrite/);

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

        location / {
            ssi on;
        }

        location /v/ {
            return 200 "$request_uri|$uri|$args";
        }
    }
}

EOC

my $error = '[an error occurred while processing the directive]';
my $use = '<!--#include virtual="/none.html" stub="s" -->';

my @cases;

for my $case ([ 'latin-1', "\xe9", "\xe8" ],
	[ 'shift_jis', "\x93\xfa\x96\x7b", "\x93\xfa\x96\x70" ])
{
	my ($name, $b, $other) = @$case;
	my $set = "<!--#set var=\"v\" value=\"$b\" -->";
	my $echo = '<!--#echo var="v" -->';

	push @cases,
		["$name set", "$set$echo", $b],
		["$name set joined", "$set<!--#set var=\"w\" value=\"$b\$v$b\" -->"
			. '<!--#echo var="w" encoding="none" -->', "$b$b$b"],
		["$name echo url", "$set<!--#echo var=\"v\" encoding=\"url\" -->",
			join '', map { sprintf '%%%02X', ord } split //, $b],
		["$name default", "<!--#echo var=\"no\" default=\"$b\" -->", $b],
		["$name equal", $set . cond("\$v = $b"), 'Y'],
		["$name equal to other", $set . cond("\$v = $other"), 'N'],
		["$name not equal to other", $set . cond("\$v != $other"), 'Y'],
		["$name regex", $set . cond("\$v = /^$b\\z/"), 'Y'],
		["$name regex other", $set . cond("\$v = /$other/"), 'N'],
		["$name regex dots", $set . cond('$v = /^' . '.' x length($b)
			. '\z/'), 'Y'],
		["$name regex capture", $set . '<!--#if expr="$v = /^(.)/" -->'
			. '<!--#echo var="1" --><!--#endif -->', substr($b, 0, 1)],
		["$name include", "<!--#include virtual=\"/v/$b?$b\" -->",
			qr!\|/v/\Q$b|$b\E$!],
		["$name include request_uri", "<!--#include virtual=\"/v/$b\" -->",
			qr!^/p\d+\.html\|!],
		["$name include variable", "$set<!--#include virtual=\"/v/\$v\" -->",
			qr!\|/v/\Q$b\E\|$!],
		["$name include file", "<!--#include file=\"$b.txt\" -->",
			"file $b"],
		["$name errmsg", "<!--#config errmsg=\"$b\" --><!--#echo -->", $b],
		["$name timefmt", "<!--#config timefmt=\"$b%%\" -->"
			. '<!--#echo var="date_gmt" -->', "$b%"],
		["$name block text", "<!--#block name=\"s\" -->$b<!--#endblock -->"
			. "[$use]", "[$b]"],
		["$name block commands", "<!--#block name=\"s\" -->$set$echo"
			. "<!--#echo var=\"no\" default=\"$b\" --><!--#endblock -->"
			. "[$use]", "[$b$b]"],
		["$name block name", "<!--#block name=\"$b\" -->x<!--#endblock -->"
			. "<!--#include virtual=\"/none.html\" stub=\"$b\" -->"
			. "<!--#include virtual=\"/none.html\" stub=\"$other\" -->",
			"x$error"];

	$t->write_file("$b.txt", "file $b");
}

push @cases, ['shift_jis backslash',
	"<!--#set var=\"v\" value=\"\x95\\\\\" --><!--#echo var=\"v\" -->",
	"\x95\\"];

$t->write_file("p$_.html", $cases[$_][1]) for 0 .. $#cases;

$t->run()->plan(scalar @cases);

for my $i (0 .. $#cases) {
	my ($name, undef, $want) = @{$cases[$i]};
	my ($body) = http_get("/p$i.html") =~ /\x0d\x0a\x0d\x0a(.*)/s;
	ref $want ? like($body, $want, $name) : is($body, $want, $name);
}

sub cond {
	my ($expr) = @_;
	return "<!--#if expr=\"$expr\" -->Y<!--#else -->N<!--#endif -->";
}
