#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(14);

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

        location /short/ {
            ssi_value_length 4;
        }
    }
}

EOF

mkdir($t->testdir() . '/short');

my $error = '[an error occurred while processing the directive]';

$t->run();

is(value($t, 'double', '"a\\\\"'), 'a\\', 'two backslashes, double quotes');
is(value($t, 'single', "'a\\\\'"), 'a\\', 'two backslashes, single quotes');
is(value($t, 'dq', '"a\\"b"'), 'a"b', 'double quote in double quotes');
is(value($t, 'sq', "'a\\'b'"), "a'b", 'single quote in single quotes');
is(value($t, 'sq_in_dq', '"a\\\'b"'), "a'b", 'single quote in double quotes');
is(value($t, 'dq_in_sq', "'a\\\"b'"), 'a"b', 'double quote in single quotes');
is(value($t, 'three', '"a\\\\\\"b"'), 'a\\"b', 'three backslashes and a quote');
is(value($t, 'other', '"a\\nb"'), 'a\\nb', 'other character');
is(value($t, 'dollar', '"a\\$b"'), 'a$b', 'dollar');
is(value($t, 'variable', '"\\\\$arg_x"'), '\\1', 'backslashes and a variable');

is(page($t, 'default', '<!--# echo var="arg_y" default="a\\"\\\\" encoding="none" -->'),
	'a\\"\\\\', 'default is as written');
is(page($t, 'if', '<!--# if expr="$arg_x = /^\\\\d/" -->Y<!--# endif -->'),
	'Y', 'backslashes in a pattern');

is(value($t, 'short/fits', '"ab\\\\"'), 'ab\\', 'length with backslashes');
like(value($t, 'short/long', '"abc\\\\"'), qr/^\Q$error\E/,
	'length counts both backslashes');

sub value {
	my ($t, $name, $value) = @_;
	return page($t, $name, "<!--# set var=\"a\" value=$value -->"
		. '<!--# echo var="a" encoding="none" -->');
}

sub page {
	my ($t, $name, $text) = @_;
	$t->write_file("$name.html", $text);
	return http_get("/$name.html?x=1") =~ /\x0d\x0a\x0d\x0a(.*)\z/s
		? $1 : undef;
}
