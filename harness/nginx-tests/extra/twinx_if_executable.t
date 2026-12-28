#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @files = qw/0100 0700 0755 0610 0601 0010 0001 0644/;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(19);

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

        location / {
            set $x "";
            set $n "";
            if (-x $request_filename) { set $x "x"; }
            if (!-x $request_filename) { set $n "!x"; }
            return 200 "[$x$n]";
        }

        location /cached/ {
            alias %%TESTDIR%%/;
            open_file_cache max=100;
            set $x "";
            set $n "";
            if (-x $request_filename) { set $x "x"; }
            if (!-x $request_filename) { set $n "!x"; }
            return 200 "[$x$n]";
        }
    }
}

END

my $d = $t->testdir();
for (@files) {
	$t->write_file("f$_", 'file');
	chmod oct($_), "$d/f$_" or die "chmod f$_: $!";
}
mkdir "$d/d0711" or die "mkdir: $!";
chmod 0711, "$d/d0711" or die "chmod d0711: $!";

$t->run();

for my $at ('', '/cached') {
	for (grep { !$at || $_ ne '0100' } @files) {
		like(http_get("$at/f$_"), qr/\[@{[oct($_) & 0100 ? 'x' : '!x']}\]$/, "$at/f$_");
	}
	like(http_get("$at/d0711"), qr/\[x\]$/, "$at/d0711");
	like(http_get("$at/none"), qr/\[!x\]$/, "$at/none");
}
