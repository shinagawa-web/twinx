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

    map $request_uri $words {
        default 0;
        "~(?:w101|w102|w103|w104|w105|w106|w107|w108|w109|w110|w111|w112|w113|w114|w115|w116|w117|w118|w119|w120|w121|w122|w123|w124|w125|w126|w127|w128|w129|w130|w131|w132|w133|w134|w135|w136|w137|w138|w139|w140|w141|w142|w143|w144|w145|w146|w147|w148|w149|w150|w151|w152|w153|w154|w155|w156|w157|w158|w159|w160|w161|w162|w163|w164)(?!=ok)" 1;
    }

    map $request_uri $others {
        default 0;
        "~(?:w201|w202|w203|w204|w205|w206|w207|w208|w209|w210|w211|w212|w213|w214|w215|w216|w217|w218|w219|w220|w221|w222|w223|w224|w225|w226|w227|w228|w229|w230|w231|w232|w233|w234|w235|w236|w237|w238|w239|w240|w241|w242|w243|w244|w245|w246|w247|w248|w249|w250|w251|w252|w253|w254|w255|w256|w257|w258|w259|w260|w261|w262|w263|w264)(?!=ok)" 1;
    }

    map $request_uri $loop {
        default          0;
        "~(?:a|b)*+z"    1;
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

        location /words/ {
            return 200 "words $words $others";
        }

        location /run/ {
            return 200 "run $loop";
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
        server_name  ~^(twice)$;

        location / {
            return 200 "once";
        }

        location ~ (\w+)=\1(?!x) {
            return 200 "twice $1";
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

$t->run()->plan(48);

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
is(body('/words/' . 'w' x 7000 . 'w164/w264'), 'words 1 1', 'map, two long lists of words');
is(body('/words/' . 'w1' x 3500 . 'w264'), 'words 0 1', 'map, second list of words');
is(body('/words/' . 'w2' x 3500), 'words 0 0', 'map, lists of words, not matched');
is(body('/run/' . 'a' x 7000 . '/z'), 'run 1', 'map, possessive loop');
is(body('/run/' . 'a' x 7000), 'run 0', 'map, possessive loop, not matched');
is(body('/' . 'a' x 800 . '/1=1', 'twice'), 'twice 1', 'captures of a slow location');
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
