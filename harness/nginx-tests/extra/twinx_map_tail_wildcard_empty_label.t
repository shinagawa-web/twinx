#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map rewrite stream stream_map stream_return/);

my @found = (
	['a', 'none'],
	['a.', 'none'],
	['a..', 'tail'],
	['a...', 'tail'],
	['a..b', 'tail'],
	['a.b', 'tail'],
	['a.b.', 'tail'],
	['a.b..', 'longer'],
	['A..', 'tail'],
	['c.d..', 'none'],
	['r..', 'tail'],
	['.', 'none'],
	['..', 'none'],
);

$t->plan(2 * @found);

my $maps = join "\n", map { <<"END" } 0 .. $#found;
    map $found[$_][0] \$m$_ {
        hostnames;
        default none;
        a.*     tail;
        a.b.*   longer;
        r.*     tail;
        ~^r     regex;
    }
END
my $all = join ' ', map { "\$m$_" } 0 .. $#found;

$t->write_file_expand('nginx.conf', <<"END");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$maps

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "[$all]";
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

$maps

    server {
        listen  127.0.0.1:8081;
        return  "[$all]";
    }
}

END

$t->run();

my %answers = (http => http_get('/'), stream => stream('127.0.0.1:' . port(8081))->read());

for my $block (qw/http stream/) {
	my @values = split ' ', $answers{$block} =~ /\[(.*)\]/ ? $1 : '';
	is($values[$_], $found[$_][1], "$block $found[$_][0]") for 0 .. $#found;
}
