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

    map $args $map {
        default        none;
        "~\<\?php"     php;
        "~\<!--"       comment;
        "~\</"         end;
        "~\?\>"        close;
        "~*\<script"   script;
        "~\b{start}"   border;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /if {
            set $if none;
            if ($args ~ "\<\?php") {
                set $if php;
            }
            if ($args ~ "\<!--") {
                set $if comment;
            }
            if ($args ~ "\</") {
                set $if end;
            }
            if ($args ~ "\?\>") {
                set $if close;
            }
            if ($args ~* "\<script") {
                set $if script;
            }
            if ($args ~ "\b{start}") {
                set $if border;
            }
            return 200 "if:$if map:$map";
        }

        location /query {
            if ($query_string ~* "(\<|%3C).*script.*(\>|%3E)") {
                return 200 "query:yes";
            }
            return 200 "query:no";
        }

        location /loc/ {
            return 200 "loc:none";
        }
        location ~ "^/loc/.*\<\?php" {
            return 200 "loc:php";
        }
        location ~ "^/loc/.*\<!--" {
            return 200 "loc:comment";
        }
        location ~ "^/loc/.*\</" {
            return 200 "loc:end";
        }
        location ~ "^/loc/.*\?\>" {
            return 200 "loc:close";
        }
        location ~* "^/loc/.*\<script" {
            return 200 "loc:script";
        }
        location ~ "^/loc/.*\b{start}" {
            return 200 "loc:border";
        }
    }
}

END

my @cases = (
	['<?php', 'php'], ['?php', 'none'],
	['<!--', 'comment'], ['a!--', 'none'],
	['a</b', 'end'], ['a/b', 'none'],
	['a?>', 'close'], ['?a', 'none'],
	['<SCRIPT', 'script'], ['a script', 'none'],
	['a{start}', 'border'], ['start', 'none'],
);

$t->run()->plan(2 * @cases + 4);

for (@cases) {
	my ($text, $found) = @$_;

	(my $args = $text) =~ s/ /+/g;
	(my $uri = $text) =~ s/([^\w\/])/sprintf '%%%02X', ord $1/ge;

	like(http_get("/if?$args"), qr/if:$found map:$found$/,
		"if and map, $text");
	like(http_get("/loc/$uri"), qr/loc:$found$/, "location, $text");
}

like(http_get('/query?q=description'), qr/query:no$/, 'query, a word');
like(http_get('/query?q=a+script+b'), qr/query:no$/, 'query, no brackets');
like(http_get('/query?q=<script>'), qr/query:yes$/, 'query, brackets');
like(http_get('/query?q=%3Cscript%3E'), qr/query:yes$/,
	'query, encoded brackets');
