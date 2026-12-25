#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $uri $mapped {
        default $uri;
    }

    log_format u "$request_uri $uri $document_uri $request_filename";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/u.log u;
        add_header X-Out "$uri $document_uri $request_filename" always;

        root %%TESTDIR%%/data;

        location /r/ {
            try_files /x.html =404;
        }
        location /s/ {
            try_files $uri /x.html =404;
        }
        location /m/ {
            set $kept "$mapped";
            try_files /x.html =404;
            add_header X-Out "$kept $mapped $uri $args";
        }
        location /i/ {
            alias %%TESTDIR%%/data/;
            try_files /x.html =404;
        }
        location ~ ^/x/ {
            alias %%TESTDIR%%/data;
            try_files /x.html =404;
        }
        location /n/ {
            try_files /none =404;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/data");
$t->write_file('data/x.html', 'X');
$t->run();

is(out($t, '/r/q'), '/x.html /x.html DIR/data/x.html', 'name');
is(out($t, '/s/q'), '/x.html /x.html DIR/data/x.html', 'second name');
is(out($t, '/m/q?a=1'), '/m/q /m/q /x.html a=1', 'map and set keep');
is(out($t, '/i/q'), '/i//x.html /i//x.html DIR/data//x.html', 'alias');
is(out($t, '/x/q'), '/x.html /x.html DIR/data/x.html', 'alias, regex');
is(out($t, '/n/q'), '/n/q /n/q DIR/data/n/q', 'not found');

$t->stop();

my $log = $t->read_file('u.log');
$log =~ s/\Q$d\E/DIR/g;
like($log, qr!^/r/q /x.html /x.html DIR/data/x.html$!m, 'log');
like($log, qr!^/s/q /x.html /x.html DIR/data/x.html$!m, 'log, second name');

sub out {
	my ($t, $uri) = @_;
	my $d = $t->testdir();
	my ($h) = http_get($uri) =~ /^X-Out: (.*?)\x0d$/m;
	$h =~ s/\Q$d\E/DIR/g if defined $h;
	return $h;
}
