#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http geo rewrite/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    geo $arg_ip $mapped_net {
        ::ffff:0.0.0.0/96   b;
        0.0.0.0/0           a;
    }

    geo $arg_ip $deleted {
        default             x;
        delete              0.0.0.0/0;
    }

    geo $arg_ip $six {
        ::/0                six;
    }

    geo $arg_ip $wide {
        ranges;
        default                   none;
        0.0.0.0-255.255.255.254   any;
    }

    geo $arg_ip $split {
        ranges;
        default                   d;
        10.0.0.0-10.255.255.255   a;
        10.1.0.0-10.1.0.255       b;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "m=$mapped_net;d=$deleted;s=$six;w=$wide;p=$split;\n";
        }
    }
}

END

$t->run();

like(http_get('/?ip=192.0.2.1'), qr/^m=a;d=;s=;w=any;p=d;$/m,
	'IPv4 client looks only at IPv4 networks');
like(http_get('/?ip=::ffff:10.1.0.5'), qr/^m=a;d=;s=;w=any;p=b;$/m,
	'IPv4-mapped client is an IPv4 client');
like(http_get('/?ip=10.1.1.0'), qr/^m=a;d=;s=;w=any;p=a;$/m,
	'range around a split range');
like(http_get('/?ip=2001:db8::1'), qr/^m=;d=x;s=six;w=none;p=d;$/m,
	'IPv6 client looks only at IPv6 networks');
