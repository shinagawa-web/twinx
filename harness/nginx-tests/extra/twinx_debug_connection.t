#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(3);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
    debug_connection 127.0.0.1;
    debug_connection not-an-address;
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 ok;
        }
    }
}

EOF

$t->run();

like(http_get('/'), qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0aok$/s, 'served');

$t->stop();

my $log = $t->read_file('error.log');
my @ignored = $log =~ /\[warn\] .*"debug_connection" is ignored, you need to rebuild nginx using --with-debug option to enable it/g;
is(scalar @ignored, 2, 'each debug_connection ignored');
unlike($log, qr/\[debug\]/, 'no debug lines');
