#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite mp4 flv/)->has_daemon('ffmpeg')
	->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types {
        text/html   html;
        text/css    css;
        video/mp4   mp4;
        video/x-flv flv;
    }
    default_type application/x-default;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /page.html { alias %%TESTDIR%%/data/page; }
        location = /install {
            default_type text/plain;
            alias %%TESTDIR%%/x/install.html;
        }
        location = /both.css { alias %%TESTDIR%%/x/install.html; }
        location ~ ^/re/(.*)\.html$ { alias %%TESTDIR%%/data/$1; }
        location /plain/ { alias %%TESTDIR%%/x/; }

        location = /v.mp4 { mp4; alias %%TESTDIR%%/data/movie; }
        location = /v { mp4; alias %%TESTDIR%%/x/v.mp4; }
        location = /f.flv { flv; alias %%TESTDIR%%/data/page; }
        location = /f { flv; alias %%TESTDIR%%/x/f.flv; }

        location /try/ { root %%TESTDIR%%; try_files /data/page =404; }
        location = /try.css { root %%TESTDIR%%; try_files /x/install.html =404; }
        location ~ ^/tryre/ {
            alias %%TESTDIR%%/x;
            try_files /install.html =404;
        }

        location /rewrite/ { rewrite ^ /page.html last; }
        location /break/ {
            root %%TESTDIR%%;
            rewrite ^ /x/install.html break;
        }
        location /dir.css/ { alias %%TESTDIR%%/x/; index install.html; }
        location /named/ { alias %%TESTDIR%%/x/; index page; }

        location /ret/ { return 200 ok; }
    }
}

END

my $d = $t->testdir();

mkdir("$d/data");
mkdir("$d/x");
$t->write_file('data/page', 'PAGE');
$t->write_file('x/page', 'PAGE');
$t->write_file("x/$_", $_) for qw/install.html f.flv .html a..html/;

system('ffmpeg -nostdin -loglevel quiet -y '
	. '-f lavfi -i testsrc=duration=10:size=320x200:rate=15 '
	. "-pix_fmt yuv420p -g 15 -c:v mpeg4 $d/x/v.mp4") == 0
	or die "Can't create mp4 file: $!";
$t->write_file('data/movie', $t->read_file('x/v.mp4'));

$t->run()->plan(24);

my $default = 'application/x-default';

is(type('/page.html'), 'text/html', 'alias to a file with no extension');
is(type('/install'), 'text/plain', 'alias to a file, uri with no extension');
is(type('/both.css'), 'text/css', 'alias to a file of another extension');
is(type('/re/page.html'), 'text/html', 'alias by regex');
is(type('/plain/install.html'), 'text/html', 'alias to a directory');
is(type('/plain/.html'), $default, 'name that starts with its only dot');
is(type('/plain/a..html'), 'text/html', 'two dots');

is(type('/v.mp4'), 'video/mp4', 'mp4');
is(type('/v'), $default, 'mp4, uri with no extension');
is(type('/v.mp4?start=2'), 'video/mp4', 'mp4 start');
is(type('/v?start=2'), $default, 'mp4 start, uri with no extension');
is(type('/f.flv'), 'video/x-flv', 'flv');
is(type('/f'), $default, 'flv, uri with no extension');
is(type('/f.flv?start=2'), 'video/x-flv', 'flv start');
is(type('/f?start=2'), $default, 'flv start, uri with no extension');

is(type('/try/a.html'), $default, 'try_files, type of the found file');
is(type('/try.css'), 'text/html', 'try_files, extension of the found file');
is(type('/tryre/a.css'), 'text/html', 'try_files, alias by regex');

is(type('/rewrite/a.css'), 'text/html', 'internal redirect');
is(type('/break/a.css'), 'text/html', 'rewrite break');
is(type('/dir.css/'), 'text/html', 'index');
is(type('/named/'), $default, 'index with no extension');

is(type('/ret/a.css'), 'text/css', 'return');
is(type('/ret/.css'), $default, 'return, name that starts with its only dot');

sub type {
	my ($uri) = @_;
	my $r = http_get($uri) || '';
	return $r =~ /^HTTP\/1.1 200 .*^Content-Type: ([^\x0d]*)/ms ? $1 : $r;
}
