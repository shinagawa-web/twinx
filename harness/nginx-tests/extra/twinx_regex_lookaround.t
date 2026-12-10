#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite map/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $request_uri $deny {
        default              0;
        "~\w+\.php(?!x)"     1;
    }

    map $arg_m $mapped {
        default                        none;
        "~^(?!no)(?<word>\w+)-\1$"     "twice $1 $word";
        "~*^x(?=Y)(.)"                 "ahead $1";
        "~^(?:(?=(\w))a|b)+$"          "kept $1";
        "~^(p*)*(?!x)q$"               "empty [$1]";
        "~^r++r"                       "never";
        "~^(?>s|st)u"                  "atomic";
        "~^(?|(v)1|(w)2)$"             "reset $1";
        "~^\Qy.y\E(?!z)"               "quoted";
        "~^z{X}$"                      "braces";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "root";
        }

        location ~ /\.(?!well-known) {
            return 200 "hidden";
        }

        location ~ ^/ahead/(?=.*\.php$)(\w+)/ {
            return 200 "ahead $1";
        }

        location ~ ^/behind/.*(?<=/a|/bcd)/(x+)$ {
            return 200 "behind $1";
        }

        location ~ ^/notbehind/.*(?<!\.min)\.js$ {
            return 200 "not behind";
        }

        location ~ ^/same/(\w+)/\1$ {
            return 200 "same $1";
        }

        location ~* ^/CASE/(?!no)(\w+)-\1$ {
            return 200 "case $1";
        }

        location ~ ^/(?=\xc3)(..)(?!x)(.*)$ {
            return 200 "bytes $1 $2";
        }

        location ~ ^/(?=\xff)(.)(?!x)$ {
            return 200 "raw $1";
        }

        location /rewrite/ {
            rewrite ^/rewrite/(?!keep)(?<a>\w+)/(\w+)$ /out?$2-$a? last;
            return 200 "kept";
        }

        location = /out {
            return 200 "out $args";
        }

        location /if {
            if ($arg_a ~* "^(?!b)(.)\1$") { return 200 "if $1"; }
            if ($arg_a !~ "^b(?=c)") { return 200 "not"; }
            return 200 "else";
        }

        location /deny/ {
            return 200 "deny $deny";
        }

        location /cookie {
            if ($http_cookie ~* "(?=.*bot)(?!.*google)") { return 200 "bot"; }
            return 200 "no bot";
        }

        location /map {
            return 200 $mapped;
        }

    }

    server {
        listen       127.0.0.1:8080;
        server_name  ~^(?!www\.)(?<sub>\w+)\.example\.com$;

        location / {
            return 200 "name $sub";
        }
    }
}

EOF

$t->run()->plan(42);

is(body('/.git/config'), "hidden", 'negative look-ahead');
is(body('/.well-known/x'), "root", 'negative look-ahead, not matched');
is(body('/.well-known/.x'), "hidden", 'negative look-ahead, later');
is(body('/ahead/app/i.php'), "ahead app", 'look-ahead');
is(body('/ahead/app/i.html'), "root", 'look-ahead, not matched');
is(body('/behind/a/xx'), "behind xx", 'look-behind');
is(body('/behind/bcd/x'), "behind x", 'look-behind, other length');
is(body('/behind/cd/x'), "root", 'look-behind, not matched');
is(body('/notbehind/a.js'), "not behind", 'negative look-behind');
is(body('/notbehind/a.min.js'), "root", 'negative look-behind, not matched');
is(body('/same/ab/ab'), "same ab", 'backreference');
is(body('/same/ab/aB'), "root", 'backreference, other case');
is(body('/case/Ab-aB'), "case Ab", 'caseless backreference');
is(body('/case/No-no'), "root", 'caseless look-ahead');
is(body('/%C3%A9%C3%A8'), "bytes \xc3\xa9 \xc3\xa8", 'UTF-8 URI');
is(body('/%C3%A9x'), "root", 'UTF-8 URI, not matched');
is(body('/%FF'), "raw \xff", 'URI that is not UTF-8');
is(body('/rewrite/a/b'), "out b-a", 'rewrite');
is(body('/rewrite/keep/b'), "kept", 'rewrite, not matched');
is(body('/if?a=xX'), "if x", 'if');
is(body('/if?a=bb'), "not", 'if, not matched');
is(body('/if?a=bc'), "else", 'if, negative');
is(body('/map?m=ab-ab'), "twice ab ab", 'map');
is(body('/map?m=no-no'), "none", 'map, not matched');
is(body('/map?m=Xy'), "ahead y", 'map, caseless');
is(body('/map?m=ab'), "kept a", 'capture in a look-ahead that was left');
is(body('/map?m=ppq'), "empty []", 'capture of an empty last round');
is(body('/map?m=rrr'), "none", 'possessive');
is(body('/map?m=stu'), "none", 'atomic, not matched');
is(body('/map?m=su'), "atomic", 'atomic');
is(body('/map?m=w2'), "reset w", 'branch reset');
is(body('/map?m=y.y'), "quoted", 'quoted');
is(body('/map?m=y.yz'), "none", 'quoted, not matched');
is(body('/map?m=z{X}'), "braces", 'braces that are no quantifier');
is(body('/deny/' . 'a' x 1500 . '/x.php'), 'deny 1', 'map, long URI');
is(body('/deny/' . 'a' x 7000 . '/x.php'), 'deny 1', 'map, longer URI');
is(body('/deny/' . 'a' x 7000 . '/x.phpx'), 'deny 0', 'map, longer URI, not matched');
is(body('/cookie', undef, 'a' x 7000), 'no bot', 'if, long cookie, not matched');
is(body('/cookie', undef, 'a' x 7000 . 'Bot'), 'bot', 'if, long cookie');
is(body('/', 'a.example.com'), 'name a', 'server_name');
is(body('/', 'A.EXAMPLE.com'), 'name a', 'server_name, other case');
is(body('/', 'www.example.com'), 'root', 'server_name, not matched');

sub body {
	my ($uri, $host, $cookie) = @_;
	$host = 'localhost' unless defined $host;
	$cookie = defined $cookie ? "Cookie: $cookie\x0d\x0a" : '';
	my $r = http("GET $uri HTTP/1.0\x0d\x0aHost: $host\x0d\x0a$cookie\x0d\x0a");
	return undef unless defined $r && $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
	return $1;
}
