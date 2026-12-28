#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(9);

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
        error_log    %%TESTDIR%%/encoding.log error;
    }
}

EOF

my $set = '<!--#set var="a" value="< >" -->';

$t->write_file('first.html', $set . e('nosuch') . e());
$t->write_file('none.html', $set . e('none') . e('nosuch') . e());
$t->write_file('url.html', $set . e('url') . e('URL') . e());
$t->write_file('block.html', $set . e('none') . '<!--#block name="s" -->'
	. e('url') . e('nosuch') . e() . '<!--#endblock -->'
	. '<!--#include virtual="/missing.html" stub="s" -->' . e());
$t->write_file('empty.html', '(<!--#echo var="b" default="" encoding="x" -->)');

$t->run();

my ($body, @lines) = page($t, '/first.html');
is($body, '(&lt; &gt;)(&lt; &gt;)', 'entity by default');
is("@lines", 'unknown encoding "nosuch" in the "echo" command while sending '
	. 'response to client, client: 127.0.0.1, server: localhost, '
	. 'request: "GET /first.html HTTP/1.0", host: "localhost"', 'line');

($body, @lines) = page($t, '/none.html');
is($body, '(< >)(< >)(< >)', 'none is kept');
is(@lines, 1, 'none is kept, one line');

($body, @lines) = page($t, '/url.html');
is($body, '(%3C%20%3E)(%3C%20%3E)(%3C%20%3E)', 'url is kept');
like("@lines", qr/^unknown encoding "URL" in/, 'name in capitals is unknown');

($body) = page($t, '/block.html');
is($body, '(< >)(%3C%20%3E)(%3C%20%3E)(%3C%20%3E)(< >)', 'in a block');

($body, @lines) = page($t, '/empty.html');
is($body, '()', 'nothing to print');
is(@lines, 0, 'nothing to print, nothing logged');

sub e {
	my ($encoding) = @_;
	my $param = defined $encoding ? qq{ encoding="$encoding"} : '';
	return qq{(<!--#echo var="a"$param -->)};
}

sub page {
	my ($t, $uri) = @_;
	my $before = length $t->read_file('encoding.log');
	my ($body) = http_get($uri) =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	my $log = substr($t->read_file('encoding.log'), $before);
	return $body, $log =~ /\[error\] \S+ \*\d+ (.*)/g;
}
