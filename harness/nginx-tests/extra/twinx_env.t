#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

env TZ=TWX-9;
env TWINX_A=v;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "$time_local";
        }
    }
}

EOF

$ENV{TZ} = 'TWY-5';

$t->run();

my $time = qr/\x0d\x0a\x0d\x0a\d\d\/\w{3}\/\d{4}:\d\d:\d\d:\d\d/;
like(http_get('/'), qr/$time \+0500$/s, 'time_local offset from the started TZ');
unlike(http_get('/'), qr/$time \+0900$/s, 'env TZ value not used for time_local');
