#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(10);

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

        location / {
            ssi on;
        }
    }
}

EOF

my $error = '[an error occurred while processing the directive]';

$t->write_file('self.html', 'x<!--#include virtual="/self.html" -->y');
$t->write_file('a.html', 'a<!--#include virtual="/b.html?c=1" -->');
$t->write_file('b.html', 'b<!--#include virtual="/a.html" -->');
$t->write_file("n$_.html", "$_,<!--#include virtual=\"/n" . ($_ + 1)
	. '.html" -->') for 1 .. 59;
$t->write_file('n60.html', 'end');
$t->write_file("s$_.html", "$_,<!--#include virtual=\"/s" . ($_ + 1)
	. '.html" -->') for 1 .. 51;
$t->write_file('s52.html', '<!--#include virtual="/n60.html" set="v" -->'
	. '[<!--#echo var="v" default="none" -->]');

$t->run();

my $r = http_get('/self.html');
like($r, qr/ 200 OK/, 'self status');
is(body($r), 'x' x 52 . $error . 'y' x 52, 'self');

$r = http_get('/a.html');
like($r, qr/ 200 OK/, 'two pages status');
is(body($r), 'ab' x 26 . $error, 'two pages');

is(body(http_get('/n9.html')), join(',', 9 .. 59) . ',end', 'chain at the limit');
is(body(http_get('/n8.html')), join(',', 8 .. 59) . ",$error", 'chain over the limit');

is(body(http_get('/s1.html')), join(',', 1 .. 51) . ",$error" . '[]', 'set');

$t->stop();

my $log = $t->read_file('error.log');

is(cycles('/self.html', '/self.html'), 1, 'log self');
is(cycles('/a.html', '/b.html'), 1, 'log two pages');
is(cycles('/n60.html', '/n59.html'), 1, 'log chain');

sub body {
	my ($r) = @_;
	$r =~ s/.*?\x0d\x0a\x0d\x0a//s;
	return $r;
}

sub cycles {
	my ($uri, $sub) = @_;
	return scalar(() = $log =~ /\ \[error\]\ \d+\#\d+:\ \*\d+\ subrequests\ cycle
		\ while\ processing\ "\Q$uri\E"\ while\ sending\ response\ to\ client,
		\ client:\ [^,]+,\ server:\ localhost,\ request:\ "[^"]+",
		\ subrequest:\ "\Q$sub\E",\ host:\ "localhost"\n/xg);
}
