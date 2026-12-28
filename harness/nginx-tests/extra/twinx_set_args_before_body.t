#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use MIME::Base64;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy access auth_basic auth_request limit_req limit_conn/)
	->has(qw/rewrite/)->plan(14);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone   $uri  zone=req:1m  rate=1000r/s;
    limit_conn_zone  $uri  zone=conn:1m;

    log_format  args  '$uri $status [$args][$is_args][$request_uri] a:$a';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log   %%TESTDIR%%/args.log  args;
        rewrite_log  on;

        location /access {
            allow       all;
            set         $a     "${a}x";
            set         $args  "x=1";
            rewrite     ^/other  /never;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /basic {
            auth_basic            closed;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            set                   $a     "${a}x";
            set                   $args  "$args&x=1";
            proxy_pass            http://127.0.0.1:8081;
        }

        location /request {
            auth_request  /auth;
            set           $a     "${a}x";
            set           $args  "x=1";
            proxy_pass    http://127.0.0.1:8081;
        }

        location /req {
            limit_req   zone=req burst=10 nodelay;
            set         $a     "${a}x";
            set         $args  "y=2";
            proxy_pass  http://127.0.0.1:8081;
        }

        location /conn {
            limit_conn  conn 10;
            set         $a     "${a}x";
            set         $args  "x=1";
            proxy_pass  http://127.0.0.1:8081;
        }

        location /if {
            allow       all;
            proxy_pass  http://127.0.0.1:8081;
            if ($arg_b) {
                set  $a     "${a}x";
                set  $args  "x=1";
            }
        }

        location = /auth {
            internal;
            return  204;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            proxy_pass  http://127.0.0.1:8082;
            proxy_set_header  X-Body  $request_body;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return  200  "seen:$request_uri:$http_x_body:";
        }
    }
}

EOC

$t->write_file('htpasswd', 'user:{PLAIN}right' . "\n");

$t->run();

my @cases = (
	[ 'access', '/access?x=1' ],
	[ 'basic', '/basic?b=2&x=1' ],
	[ 'request', '/request?x=1' ],
	[ 'req', '/req?y=2' ],
	[ 'conn', '/conn?x=1' ],
	[ 'if', '/if?x=1' ],
);

for (@cases) {
	my ($name, $seen) = @$_;
	like(get($name), qr/seen:\Q$seen\E::/, "$name - without a body");
	like(post($name), qr/seen:\Q$seen\E:0123456789:/, "$name - with a body");
}

$t->stop();

is($t->read_file('args.log'), join('', map {
	my ($name, $seen) = @$_;
	my ($args) = $seen =~ /\?(.*)/;
	("/$name 200 [$args][?][/$name?b=2] a:x\n") x 2;
} @cases), 'log');

is(() = $t->read_file('error.log') =~ /"\^\/other" does not match/g, 2,
	'rewrite_log - once for each request');

sub get {
	my ($name) = @_;
	return answer(http(head('GET', $name) . CRLF, start => 1));
}

sub post {
	my ($name) = @_;
	my $s = http(head('POST', $name) . 'Content-Length: 10' . CRLF . CRLF,
		start => 1);
	select undef, undef, undef, 0.3;
	print $s '0123456789';
	return answer($s);
}

sub head {
	my ($method, $name) = @_;
	return "$method /$name?b=2 HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Authorization: Basic ' . encode_base64('user:right', '') . CRLF;
}

sub answer {
	my ($s) = @_;
	my $got = '';

	while ($got !~ /seen:\S*:\S*:/ && IO::Select->new($s)->can_read(3)) {
		$s->sysread($got, 4096, length $got) or last;
	}

	log_in($got);
	return $got;
}
