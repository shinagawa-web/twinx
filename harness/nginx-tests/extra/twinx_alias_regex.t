#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# Tests for alias in a regex location: the alias is used as written, with
# its captures and variables, and nothing of the URI is added to it.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(7);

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

        location ~ ^/file/ {
            alias %%TESTDIR%%/dir/f.txt;
        }
        location ~ ^/name/ {
            alias %%TESTDIR%%/dir/f.txt;
            return 200 "f=$request_filename";
        }
        location ~ ^/cap/(.+)$ {
            alias %%TESTDIR%%/dir/$1;
        }
        location ~ ^/capname/(.+)$ {
            alias %%TESTDIR%%/dir/$1;
            return 200 "f=$request_filename";
        }
        location ~ ^/arg/ {
            alias %%TESTDIR%%/dir/$arg_f;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/dir");
$t->write_file('dir/f.txt', 'FILE');
$t->write_file('dir/g.txt', 'G');

$t->run();

###############################################################################

like(http_get('/file/x'), qr/200 OK.*FILE$/s, 'regex alias without variables');
like(http_get('/file/g.txt'), qr/200 OK.*FILE$/s,
	'regex alias without variables, the URI is not added');
like(http_get('/name/x/y'), qr/f=\Q$d\E\/dir\/f\.txt$/s,
	'regex alias without variables, request_filename');
like(http_get('/cap/g.txt'), qr/200 OK.*G$/s, 'regex alias with a capture');
like(http_get('/capname/g.txt'), qr/f=\Q$d\E\/dir\/g\.txt$/s,
	'regex alias with a capture, request_filename');
like(http_get('/arg/zz?f=g.txt'), qr/200 OK.*G$/s, 'regex alias with a variable');
like(http_get('/arg/f.txt?f=g.txt'), qr/200 OK.*G$/s,
	'regex alias with a variable, the URI is not added');

###############################################################################
