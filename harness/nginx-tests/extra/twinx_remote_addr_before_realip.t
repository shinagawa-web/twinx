#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http realip rewrite map access/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    real_ip_header X-Real-IP;

    map $remote_addr $mapped {
        default $remote_addr;
    }

    map $binary_remote_addr $binary {
        "~^\x7f"  connection;
        default   found;
    }

    map $remote_port $has_port {
        ""       found;
        default  connection;
    }

    log_format addr "$uri $remote_addr";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set_real_ip_from 127.0.0.1;
        set $x $remote_addr;

        location / { return 200 "$remote_addr $binary $has_port"; }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log %%TESTDIR%%/addr.log addr;

        location /none {
            set_real_ip_from 127.0.0.1;
            try_files /no /page;
        }

        location /if {
            set_real_ip_from 127.0.0.1;
            if ($remote_addr = 192.0.2.1) {
                return 200 "taken";
            }
            try_files /no /page;
        }

        location /map {
            set_real_ip_from 127.0.0.1;
            set $x $mapped;
            try_files /no /page;
        }

        location /binary {
            set_real_ip_from 127.0.0.1;
            set $x $binary_remote_addr;
            try_files /no /page;
        }

        location /port {
            set_real_ip_from 127.0.0.1;
            set $x $remote_port;
            try_files /no /page;
        }

        location /denied {
            set_real_ip_from 127.0.0.1;
            set $x $remote_addr;
            deny 192.0.2.1;
            error_page 403 =200 /page;
        }

        location /page { return 200 "$remote_addr $binary $has_port"; }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        set $x $remote_addr;

        location / {
            set_real_ip_from 127.0.0.1;
            try_files /no /page;
        }

        location /page { return 200 "$remote_addr $binary $has_port"; }
    }
}

END

$t->run();

is(body(8080, '/'), '192.0.2.1 found found', 'found before it is read');
is(body(8081, '/none'), '192.0.2.1 found found', 'not read before');
is(body(8081, '/if'), '127.0.0.1 found found', 'if');
is(body(8081, '/map'), '127.0.0.1 found found', 'map');
is(body(8081, '/binary'), '192.0.2.1 connection found', 'binary address');
is(body(8081, '/port'), '192.0.2.1 found connection', 'port');
is(body(8081, '/denied'), '127.0.0.1 found found', 'access uses the found address');
is(body(8082, '/'), '127.0.0.1 found found', 'set in the server');

$t->stop();

is($t->read_file('addr.log'), join('', map { "/page $_\n" }
	qw/192.0.2.1 127.0.0.1 127.0.0.1 192.0.2.1 192.0.2.1 127.0.0.1/), 'log');

sub body {
	my ($port, $uri) = @_;
	my $r = http(<<EOF_REQUEST, socket => IO::Socket::INET->new(
GET $uri HTTP/1.0
X-Real-IP: 192.0.2.1

EOF_REQUEST
		Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($port)));
	my ($body) = ($r || '') =~ /\x0d?\x0a\x0d?\x0a(.*)/s;
	return $body;
}
