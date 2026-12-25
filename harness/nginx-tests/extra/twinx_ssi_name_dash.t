#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi proxy/)->plan(9);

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

        location = /error {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

my $if = '<!--#if expr="$arg_x = 1" -->';
my $block = '<!--#block name="one" -->';
my $stub = '<!--#include virtual="/error" stub="one" -->';

$t->write_file('spaces.html', "A${if}IN<!--#else -->OUT<!--#endif -->AFTER");
$t->write_file('endif.html', "A${if}IN<!--#endif-->AFTER");
$t->write_file('else.html', "A${if}IN<!--#else-->OUT<!--#endif-->AFTER");
$t->write_file('block.html', "A${block}STUB<!--#endblock-->B${stub}C");
$t->write_file('unused.html', "A${block}STUB<!--#endblock-->AFTER");
$t->write_file('param.html', 'A<!--#echo var-x="arg_x" -->AFTER');

$t->run();

is(body('/spaces.html?x=0'), 'AOUTAFTER', 'spaces, false');
is(body('/spaces.html?x=1'), 'AINAFTER', 'spaces, true');
is(body('/endif.html?x=0'), 'AAFTER', 'endif, false');
is(body('/endif.html?x=1'), 'AINAFTER', 'endif, true');
is(body('/else.html?x=0'), 'AOUTAFTER', 'else, false');
is(body('/else.html?x=1'), 'AINAFTER', 'else, true');
is(body('/block.html'), 'ABSTUBC', 'endblock');
is(body('/unused.html'), 'AAFTER', 'endblock, block not used');
is(body('/param.html?x=1'),
	'A[an error occurred while processing the directive]AFTER',
	'dash in a parameter name');

sub body {
	my ($uri) = @_;
	return http_get($uri) =~ /\x0d\x0a\x0d\x0a(.*)\z/s ? $1 : undef;
}
