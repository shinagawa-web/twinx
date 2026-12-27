#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(7);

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
    }
}

EOC

$t->write_file('plain.html', '(<!--#echo var="a" -->)');
$t->write_file('none.html', '(<!--#echo var="a" encoding="none" -->)');

page($t, 'kept', e('none') . e() . e());
page($t, 'url', e('url') . e() . e());
page($t, 'entity', e('none') . e('entity') . e() . e('url') . e());
page($t, 'nothing', '<!--#echo var="b" default="" encoding="none" -->' . e());
page($t, 'outer', e('none') . '<!--#include virtual="/plain.html" -->' . e());
page($t, 'inner', '<!--#include virtual="/none.html" wait="yes" -->' . e());
page($t, 'block', e('url') . '<!--#block name="s" -->' . e() . e('none')
	. '<!--#endblock -->' . e()
	. '<!--#include virtual="/missing.html" stub="s" -->');

$t->run();

is(get('kept'), '(< >)(< >)(< >)', 'none is kept');
is(get('url'), '(%3C%20%3E)(%3C%20%3E)(%3C%20%3E)', 'url is kept');
is(get('entity'), '(< >)(&lt; &gt;)(&lt; &gt;)(%3C%20%3E)(%3C%20%3E)',
	'entity after none, then url');
is(get('nothing'), '(&lt; &gt;)', 'not set by an echo of nothing');
is(get('outer'), '(< >)(&lt; &gt;)(< >)', 'not kept in an included page');
is(get('inner'), '(< >)(&lt; &gt;)', 'not kept after an included page');
is(get('block'), '(%3C%20%3E)(%3C%20%3E)(&lt; &gt;)(< >)',
	'a block has its own');

sub e {
	my ($encoding) = @_;
	my $param = defined $encoding ? qq{ encoding="$encoding"} : '';
	return qq{(<!--#echo var="a"$param -->)};
}

sub page {
	my ($t, $name, $body) = @_;
	$t->write_file("$name.html", '<!--#set var="a" value="< >" -->' . $body);
}

sub get {
	my ($name) = @_;
	my $r = http_get("/$name.html");
	return $r =~ /\x0d\x0a\x0d\x0a(.*)/s ? $1 : $r;
}
