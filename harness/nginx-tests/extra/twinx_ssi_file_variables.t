#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location / {
            ssi on;
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('echo.html', '[<!--# echo var="request_filename" -->]');
$t->write_file('root.html', '[<!--# echo var="document_root" -->]');
$t->write_file('if.html',
	'[<!--# if expr="$request_filename" -->yes<!--# else -->no<!--# endif -->]');
$t->write_file('set.html',
	'[<!--# set var="f" value="$request_filename" --><!--# echo var="f" -->]');

$t->run();

like(http_get('/echo.html'), qr/\[\Q$d\E\/echo\.html\]/, 'echo on the first request');
like(http_get('/root.html'), qr/\[\Q$d\E\]/, 'echo document_root');
like(http_get('/if.html'), qr/\[yes\]/, 'if');
like(http_get('/set.html'), qr/\[\Q$d\E\/set\.html\]/, 'set');
