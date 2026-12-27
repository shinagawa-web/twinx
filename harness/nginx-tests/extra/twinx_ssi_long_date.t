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
            ssi_value_length 4096;
        }
    }
}

EOC

my $echo = '[<!--#echo var="date_gmt" -->]';
my $error = '[an error occurred while processing the directive]';

my @cases = (
	['63 bytes', 'x' x 63, $echo, '[' . 'x' x 63 . ']'],
	['64 bytes', 'x' x 64, $echo, '[' . 'x' x 64 . ']'],
	['conversions', '%%' x 300, $echo, '[' . '%' x 300 . ']'],
	['2047 bytes', 'x' x 2047, $echo, '[' . 'x' x 2047 . ']'],
	['2047 bytes, local', 'x' x 2047, '[<!--#echo var="date_local" -->]',
		'[' . 'x' x 2047 . ']'],
	['2048 bytes', 'x' x 2048, $echo, "[$error]"],
	['2048 bytes, local', 'x' x 2048, '[<!--#echo var="date_local" -->]',
		"[$error]"],
	['2048 bytes, default', 'x' x 2048,
		'[<!--#echo var="date_gmt" default="none" -->]', "[$error]"],
	['2048 bytes, set', 'x' x 2048,
		'[<!--#set var="a" value="$date_gmt" -->]', undef],
	['2048 bytes, if', 'x' x 2048,
		'[<!--#if expr="$date_gmt" -->yes<!--#endif -->]', undef],
	['2048 bytes, include', 'x' x 2048,
		'[<!--#include virtual="/$date_gmt" -->]', undef],
);

for my $i (0 .. $#cases) {
	my (undef, $format, $body) = @{$cases[$i]};
	$t->write_file("p$i.html",
		"<!--#config timefmt=\"$format\" -->$body");
}

$t->run()->plan(scalar @cases);

for my $i (0 .. $#cases) {
	my ($name, undef, undef, $want) = @{$cases[$i]};
	my ($body) = http_get("/p$i.html") =~ /\x0d\x0a\x0d\x0a(.*)/s;
	is($body, $want, $name);
}
