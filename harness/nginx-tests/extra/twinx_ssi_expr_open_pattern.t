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
    }
}

EOF

my $error = '[an error occurred while processing the directive]';

$t->run();

is(page($t, 'open', '<!--# if expr="$arg_x = /x" -->Y<!--# endif -->'),
	"${error}Y$error", 'no closing slash');
is(page($t, 'not', '<!--# if expr="$arg_x != /N" -->Y<!--# endif -->'),
	"${error}Y$error", 'no closing slash, negative');
is(page($t, 'elif', '<!--# if expr="$arg_n" -->A'
	. '<!--# elif expr="$ARG_X = /E" -->B<!--# else -->C<!--# endif -->'),
	"${error}C", 'no closing slash in elif');
is(page($t, 'slash', '<!--# if expr="$arg_s = /" -->Y<!--# endif -->'),
	'Y', 'one slash is text');
is(page($t, 'closed', '<!--# if expr="$arg_x = /x/" -->Y<!--# endif -->'),
	'Y', 'closing slash');

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr!\[error\] .*invalid expression in "\$arg_x = /x" while!,
	'logged');
like($log, qr!invalid expression in "\$arg_x \!= /N" while!,
	'logged, negative');
like($log, qr!invalid expression in "\$arg_x = /E" while!,
	'logged, elif');
is(() = $log =~ /invalid expression/g, 3, 'nothing else logged');

sub page {
	my ($t, $name, $text) = @_;
	$t->write_file("$name.html", $text);
	return http_get("/$name.html?x=/x&s=/") =~ /\x0d\x0a\x0d\x0a(.*)\z/s
		? $1 : undef;
}
