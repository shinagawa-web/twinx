#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite upstream_zone/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081 resolve;
    }

    upstream port {
        zone port 64k;
        server 127.0.0.1 resolve;
    }

    resolver 127.0.0.1:%%PORT_8981_UDP%%;
    resolver_timeout 1s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://u;
        }

        location /port {
            proxy_pass http://port;
            add_header X-Address $upstream_addr always;
        }
    }

    server {
        listen       127.0.0.1:8081;
        return       200 "SEE-THIS";
    }
}

EOF

$t->run()->plan(9);

like(http_get('/'), qr/SEE-THIS$/, 'address and port');
like(http_get('/port'), qr/X-Address: 127\.0\.0\.1:80\x0d/, 'port 80');

my $resolver = 'resolver 127.0.0.1:' . port(8981) . ';';

like(tested('server 127.0.0.1 resolve;'), qr/test is successful/,
	'IPv4 address, no zone');
like(tested('zone u 64k; server 127.0.0.1 resolve;'),
	qr/test is successful/, 'IPv4 address, no resolver');
like(tested('server [::1] resolve;'), qr/test is successful/,
	'IPv6 address, no zone');
like(tested("zone u 64k; server [::1] resolve; $resolver"),
	qr/test is successful/, 'IPv6 address, zone and resolver');
like(tested('server 127.0.0.1 weight=2 resolve max_fails=0;'),
	qr/test is successful/, 'other parameters');
like(tested('server 127.0.0.1:0 resolve;'),
	qr/invalid port in upstream "127.0.0.1:0"/, 'invalid port');
like(tested('server example.net resolve;'),
	qr/resolving names at run time requires upstream "u"/, 'name, no zone');

undef $t;

sub tested {
	my ($servers) = @_;
	my $d = $t->testdir();
	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\nevents { }\n"
		. "http { %%TEST_GLOBALS_HTTP%%\nupstream u { $servers }"
		. ' server { listen 127.0.0.1:8082;'
		. " location / { proxy_pass http://u; } } }\n");
	return `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log 2>&1`;
}
