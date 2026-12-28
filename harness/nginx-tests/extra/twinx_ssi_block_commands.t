#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi proxy rewrite/);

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

        location /v {
            return 200 V;
        }

        location /off/ {
        }

        location /dead/ {
            ssi on;
            proxy_pass http://127.0.0.1:8081/;
        }
    }
}

EOC

$t->write_file('empty.html', '');

my $error = '[an error occurred while processing the directive]';
my $use = '<!--#include virtual="/none.html" stub="s" -->';
my $wait = '<!--#include virtual="/none.html" stub="s" wait="yes" -->';
my $early = '<!--#set var="v" value="early" -->';
my $late = '<!--#set var="v" value="late" -->';
my $echo = '<!--#echo var="v" -->';
my $set = '<!--#set var="v" value="in" -->';
my $include = '<!--#include virtual="/v" -->';

my @cases = (
	['echo once', $early . block("($echo)") . $late . "[$use]", '[(late)]'],
	['echo twice', $early . block("($echo)") . "$wait$late$wait",
		'(early)(late)'],
	['echo never', block("($echo)") . '[]', '[]'],
	['set once', $early . block($set) . "$echo$wait$echo", 'earlyin'],
	['set twice', $early . block("$echo$set") . "$wait$late$wait$echo",
		'earlylatein'],
	['set never', $early . block($set) . $echo, 'early'],
	['include once', block("($include)") . "[$use]", '[(V)]'],
	['include twice', block("($include)") . "[$use$use]", '[(V)(V)]'],
	['include never', block("($include)") . '[]', '[]'],
	['include in memory', block('<!--#include virtual="/v" set="v" -->'
		. "($echo)") . "[$use]", '[(V)]'],
	['if', $early . block('<!--#if expr="$v = late" -->Y<!--#else -->N'
		. '<!--#endif -->') . "$wait$late$wait", 'NY'],
	['if around', '<!--#if expr="a" -->' . block('<!--#if expr="$v" -->Y'
		. '<!--#endif -->') . "$late$use<!--#else -->N<!--#endif -->", 'Y'],
	['uri', block('<!--#echo var="uri" -->') . $use, '/none.html'],
	['context', '<!--#set var="v" value="<" -->'
		. '<!--#config errmsg="E" timefmt="T" -->'
		. '<!--#echo var="v" encoding="none" -->'
		. block("$echo<!--#echo var=\"date_gmt\" --><!--#nope -->"
		. '<!--#echo -->') . $wait . '<!--#echo -->',
		qr/^<&lt;\w+day, \S+ \S+ GMT\Q$error\EE$/],
	['config', block('<!--#config errmsg="E" timefmt="T" -->'
		. '<!--#echo var="date_gmt" --><!--#echo -->') . $wait
		. '<!--#echo -->', "TE$error"],
	['malformed', 'a' . block('b<!--#echo var=v -->c') . "[$use]",
		"a${error}[bc]"],
	['quotes', block("<!--#set  var='v'  value='x' -->(<!--#echo var='v'-->)")
		. $use, '(x)'],
	['dead upstream', $late . block("($echo)")
		. '<!--#include virtual="/dead/" stub="s" -->', '(late)'],
	['empty file', block("<!--#echo  var='v'-->")
		. '<!--#include virtual="/empty.html" stub="s" -->', $echo],
	['ssi off', block($echo)
		. '<!--#include virtual="/off/none" stub="s" -->', $echo],
	['stub in a stub', $late . '<!--#block name="i" -->' . "($echo)"
		. '<!--#endblock -->' . block('<!--#include virtual="/none.html"'
		. ' stub="i" -->') . "[$use]", '[(late)]'],
);

$t->write_file("p$_.html", $cases[$_][1]) for 0 .. $#cases;

$t->run()->plan(scalar @cases);

for my $i (0 .. $#cases) {
	my ($name, undef, $want) = @{$cases[$i]};
	my ($body) = http_get("/p$i.html") =~ /\x0d\x0a\x0d\x0a(.*)/s;
	ref $want ? like($body, $want, $name) : is($body, $want, $name);
}

sub block {
	my ($text) = @_;
	return "<!--#block name=\"s\" -->$text<!--#endblock -->";
}
