#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ dgram /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_pass udp/)->plan(3);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  status  $status;

    server {
        listen      127.0.0.1:%%PORT_8980_UDP%% udp;
        pass        127.0.0.1:8081;
        access_log  %%TESTDIR%%/status.log status;
    }
}

EOF

$t->run();

my $port = port(8980, udp => 1);
my $s = dgram("127.0.0.1:$port");
$s->write('one');
$t->waitforfile($t->testdir() . '/status.log');
select undef, undef, undef, 0.2;

$t->stop();

my $log = $t->read_file('error.log');
my @lines = $log =~ /cannot pass/g;

like($log, qr/\[error\] \S+ \*\d+ cannot pass udp connection while passing connection to port, udp client: 127\.0\.0\.1, server: 127\.0\.0\.1:$port$/m, 'error');
is(@lines, 1, 'one line');
is($t->read_file('status.log'), "500\n", 'status');
