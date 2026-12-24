#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http realip rewrite access/)->plan(16);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    root %%TESTDIR%%;
    real_ip_header X-Real-IP;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set_real_ip_from 127.0.0.1;
        client_max_body_size 1;

        error_page 400 403 404 405 413 /page?from=$remote_addr;

        location / { }
        location /return { return 404; }
        location /denied { deny all; }
        location /internal { internal; }
        location /url { error_page 404 http://example.com/$remote_addr; }
        location /named { error_page 404 @named; }
        location @named { return 200 "$remote_addr $realip_remote_addr"; }
        location /page { return 200 "$arg_from $remote_addr $realip_remote_addr"; }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /missing {
            set_real_ip_from 127.0.0.1;
            error_page 404 /page?from=$remote_addr;
        }

        location /denied {
            set_real_ip_from 127.0.0.1;
            deny 192.0.2.1;
            error_page 403 /page?from=$remote_addr;
        }

        location /return {
            set_real_ip_from 127.0.0.1;
            error_page 404 /page?from=$remote_addr;
            return 404;
        }

        location /text {
            set_real_ip_from 127.0.0.1;
            return 200 "- $remote_addr $realip_remote_addr";
        }

        location /rewrite {
            set_real_ip_from 127.0.0.1;
            rewrite ^ /page?from=rewrite last;
        }

        location /if {
            set_real_ip_from 127.0.0.1;
            if ($remote_addr = 192.0.2.1) {
                return 200 "- taken";
            }
            try_files /none /page?from=$remote_addr;
        }

        location /page { return 200 "$arg_from $remote_addr $realip_remote_addr"; }
    }
}

END

$t->run();

my $both = '192.0.2.1 192.0.2.1 127.0.0.1';
my $none = '127.0.0.1 127.0.0.1 127.0.0.1';

is(body(8080, '/missing'), $both, 'server, missing file');
is(body(8080, '/return'), $both, 'server, return');
is(body(8080, '/denied'), $both, 'server, access');
is(body(8080, '/internal'), $both, 'server, internal location');
is(body(8080, '/', "Content-Length: 5\n", 'GET', '12345'), $both, 'server, body too large');
is(body(8080, '/named'), '192.0.2.1 127.0.0.1', 'server, named location');
like(get(8080, '/url'), qr!^Location: http://example.com/192\.0\.2\.1\x0d?$!m, 'server, url');

is(body(8080, '/', "Host: a/b\n"), $none, 'server, bad request before realip');
is(body(8080, '/', "Content-Length: x\n"), $none, 'server, bad length before realip');
is(body(8080, '/', '', 'TRACE'), $none, 'server, trace before realip');

is(body(8081, '/missing'), $both, 'location, missing file');
is(body(8081, '/denied'), $both, 'location, access');
is(body(8081, '/return'), $none, 'location, return before realip');
is(body(8081, '/text'), '- 127.0.0.1 127.0.0.1', 'location, text before realip');
is(body(8081, '/rewrite'), 'rewrite 127.0.0.1 127.0.0.1',
	'location, rewrite before realip');
is(body(8081, '/if'), $both, 'location, if before realip');

sub get {
	my ($port, $uri, $headers, $method, $body) = @_;
	$headers = '' unless defined $headers;
	$method = 'GET' unless defined $method;
	$body = '' unless defined $body;
	return http(<<EOF_REQUEST . $body, socket => IO::Socket::INET->new(
$method $uri HTTP/1.0
X-Real-IP: 192.0.2.1
$headers
EOF_REQUEST
		Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($port)));
}

sub body {
	my ($body) = (get(@_) || '') =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return $body;
}
