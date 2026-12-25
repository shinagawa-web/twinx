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

is(page($t, 'before', 'var ="arg_x"'), 'A1B', 'space before');
is(page($t, 'after', 'var= "arg_x"'), 'A1B', 'space after');
is(page($t, 'both', "var  =  'arg_x'"), 'A1B', 'spaces on both sides');
is(page($t, 'tab', "var\t=\t\"arg_x\""), 'A1B', 'tabs');
is(page($t, 'crlf', "var\x0d\x0a=\x0d\x0a\"arg_x\""), 'A1B', 'CR and LF');
is(page($t, 'two', 'var = "arg_y" default = "none"'), 'AnoneB',
	'two parameters');
is(page($t, 'formfeed', "var =\x0c\"arg_x\""), "A${error}B", 'form feed');
is(page($t, 'word', 'var x="arg_x"'), "A${error}B", 'no equals sign');
is(page($t, 'unquoted', 'var = arg_x'), "A${error}B", 'no quote');

sub page {
	my ($t, $name, $params) = @_;
	$t->write_file("$name.html", "A<!--# echo $params -->B");
	return http_get("/$name.html?x=1") =~ /\x0d\x0a\x0d\x0a(.*)\z/s
		? $1 : undef;
}
