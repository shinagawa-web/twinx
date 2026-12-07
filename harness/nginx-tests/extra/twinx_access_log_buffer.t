#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: access_log buffer= and
# flush= (#1017). A buffered line stays out of the file until flush time has
# passed since it was logged, or until the process stops; a log without
# buffer= gets the line at once.
# Written in nginx-tests' style and checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(5);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format f '$uri $status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /flush {
            access_log %%TESTDIR%%/flush.log f buffer=64k flush=2s;
            return 204;
        }
        location /stop {
            access_log %%TESTDIR%%/stop.log f buffer=64k;
            access_log %%TESTDIR%%/plain.log f;
            return 204;
        }
    }
}

END

$t->run();

###############################################################################

my $d = $t->testdir();

http_get('/flush');
http_get('/stop');

ok(!-s "$d/flush.log", 'buffered line not written yet');
like($t->read_file('plain.log'), qr!^/stop 204$!m, 'unbuffered line at once');

sleep 3;

like($t->read_file('flush.log'), qr!^/flush 204$!m, 'buffered line after flush time');
ok(!-s "$d/stop.log", 'buffered line without flush not written yet');

$t->stop();

like($t->read_file('stop.log'), qr!^/stop 204$!m, 'buffered line after stop');

###############################################################################
