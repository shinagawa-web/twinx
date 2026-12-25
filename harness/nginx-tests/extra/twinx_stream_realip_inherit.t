#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_realip/)
	->plan(2);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    set_real_ip_from  127.0.0.1;

    server {
        listen            127.0.0.1:8080 proxy_protocol;
        set_real_ip_from  198.51.100.1;
        return            $remote_addr;
    }

    server {
        listen  127.0.0.1:8081 proxy_protocol;
        return  $remote_addr;
    }
}

EOF

$t->run();

my $header = "PROXY TCP4 192.0.2.1 192.0.2.2 1234 5678\r\n";

is(stream('127.0.0.1:' . port(8080))->io($header), '127.0.0.1', 'own list');
is(stream('127.0.0.1:' . port(8081))->io($header), '192.0.2.1',
	'list of the stream block');
