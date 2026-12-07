#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(4);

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

        location /i/ {
            alias %%TESTDIR%%/bar/;

            location /i/n/ {
            }
        }
        location /v/ {
            alias %%TESTDIR%%/bar/;

            location /v/n/ {
                return 200 "f=$request_filename";
            }
        }
        location /r/ {
            alias %%TESTDIR%%/bar/;

            location ~ \.txt$ {
            }
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/bar");
mkdir("$d/bar/n");
$t->write_file('bar/b', 'outer');
$t->write_file('bar/n/b', 'nested');
$t->write_file('bar/c.txt', 'outer');
$t->write_file('bar/n/c.txt', 'nested');

$t->run();

is(body('/i/b'), 'outer', 'alias location itself');
is(body('/i/n/b'), 'nested', 'nested prefix, inherited alias');
is(body('/v/n/x'), "f=$d/bar/n/x", 'nested prefix, request_filename');
is(body('/r/n/c.txt'), 'nested', 'nested regex, inherited alias');

sub body {
	my ($uri) = @_;
	my $r = http_get($uri);
	return $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : $r if defined $r;
	return 'no answer';
}
