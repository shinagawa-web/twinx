#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# A client that closes its connection while limit_req delays its request ends
# the request at once, with 499 and "client prematurely closed connection".
# The delay is a minute here, so a server that sleeps it out does not stop in
# time.

###############################################################################

use warnings;
use strict;

use Test::More;
use Time::HiRes qw/time/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http limit_req/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $server_name  zone=one:1m  rate=1r/m;

    log_format  lr  '$uri $status $limit_req_status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log  %%TESTDIR%%/lr.log  lr;
        error_log   %%TESTDIR%%/gone.log  info;

        location / {
            root  %%TESTDIR%%;
            limit_req  zone=one  burst=2;
        }
    }
}

END

$t->write_file('first', 'ok');
$t->write_file('delayed', 'ok');
$t->run();

###############################################################################

like(http_get('/first'), qr/200 OK/, 'first passes');

my $s = http_get('/delayed', start => 1);
select undef, undef, undef, 0.3;
close $s;

my $log = '';
for (1 .. 50) {
	$log = $t->read_file('lr.log');
	last if $log =~ m!^/delayed !m;
	select undef, undef, undef, 0.1;
}

like($log, qr!^/delayed 499 DELAYED$!m, 'closed during the delay');
like($t->read_file('gone.log'), qr/client prematurely closed connection/,
	'closed logged');

my $started = time();
$t->stop();
cmp_ok(time() - $started, '<', 10, 'stops without waiting for the delay');

###############################################################################
