#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http random_index/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%/www;
        add_header X-Out "$uri $args" always;

        location / {
        }
        location /v/ {
            alias %%TESTDIR%%/www/;
            index $arg_i;
        }
        location /r/ {
            alias %%TESTDIR%%/www/;
            random_index on;
        }
        location /n/ {
            alias %%TESTDIR%%/www/n/;
            index i?j;
        }
        location /s/ {
            alias %%TESTDIR%%/www/n/;
            index none /n/i?j;
        }
        location /sv/ {
            alias %%TESTDIR%%/www/n/;
            index none $arg_i;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/www");
mkdir("$d/www/a?b");
mkdir("$d/www/n");
$t->write_file('www/a', 'FILE');
$t->write_file('www/a?b/index.html', 'INDEX');
$t->write_file('www/n/i', 'CUT');
$t->write_file('www/n/i?j', 'NAME');

$t->try_run('no random_index')->plan(12);

is(out('/a%3Fb/'), '/a?b/index.html  INDEX', 'index');
is(out('/a%3Fb/?x=1'), '/a?b/index.html x=1 INDEX', 'index, arguments');
is(out('/v/a%3Fb/?i=index.html'), '/v/a?b/index.html i=index.html INDEX',
	'index with a variable');
is(out('/r/a%3Fb/'), '/r/a?b/index.html  INDEX', 'random_index');
is(out('/r/a%3Fb/?x=1'), '/r/a?b/index.html x=1 INDEX',
	'random_index, arguments');
is(out('/n/'), '/n/i?j  NAME', 'name');
is(out('/n/?x=1'), '/n/i?j x=1 NAME', 'name, arguments');
is(out('/v/n/?i=i?j'), '/v/n/i?j i=i?j NAME', 'name with a variable');
is(out('/s/'), '/n/i?j  NAME', 'absolute name');
is(out('/s/?x=1'), '/n/i?j x=1 NAME', 'absolute name, arguments');
is(out('/sv/?i=/n/i?j'), '/n/i?j i=/n/i?j NAME',
	'absolute name with a variable');
is(out('/s/?x=1?y'), '/n/i?j x=1?y NAME', 'absolute name, two marks');

sub out {
	my ($uri) = @_;
	my $r = http_get($uri);
	my ($h) = $r =~ /^X-Out: (.*?)\x0d$/m;
	my ($b) = $r =~ /\x0d\n\x0d\n(.*)/s;
	return ($h || '') . ' ' . ($b || '');
}
