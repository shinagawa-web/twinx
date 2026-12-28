#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map rewrite/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $args $upto {
        default           no;
        "~^a{,3}$"        yes;
    }

    map $args $blanks {
        default           no;
        "~^a{ 1, 3 }$"    yes;
    }

    map $args $both {
        default           no;
        "~^a{ ,3 }$"      yes;
    }

    map $args $ahead {
        default           no;
        "~^(?!b)a{,3}$"   yes;
    }

    map $args $text {
        default           no;
        "~^a{,}$"         yes;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "$upto $blanks $both $ahead $text";
        }

        location ~ "^/loc/a{,3}$" {
            return 200 "location";
        }
    }
}

END

my @cases = (
	['a', 'yes yes yes yes no'],
	['aaa', 'yes yes yes yes no'],
	['aaaa', 'no no no no no'],
	['a{,3}', 'no no no no no'],
	['a{,}', 'no no no no yes'],
);

$t->run()->plan(@cases + 3);

for (@cases) {
	my ($args, $found) = @$_;
	like(http_get("/?$args"), qr/\x0d\x0a\x0d\x0a$found$/, "map, '$args'");
}

like(http_get('/loc/'), qr/location$/, 'location, none');
like(http_get('/loc/aaa'), qr/location$/, 'location, three');
unlike(http_get('/loc/aaaa'), qr/location$/, 'location, four');
