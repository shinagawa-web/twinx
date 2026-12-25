#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy access auth_basic auth_request limit_req rewrite/)
	->plan(17);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $uri  zone=req:1m  rate=1r/m;

    log_format  body  '$uri $request_body';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            allow       all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /deny {
            deny        all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /basic {
            auth_basic            closed;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /request {
            auth_request  /auth;
            proxy_pass    http://127.0.0.1:8081;
        }

        location /limit {
            limit_req   zone=req;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /page {
            deny        all;
            error_page  403  @page;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /changed {
            deny        all;
            error_page  403  =  @page;
            proxy_pass  http://127.0.0.1:8081;
        }

        location @page {
            proxy_pass  http://127.0.0.1:8081;
        }

        location = /auth {
            internal;
            proxy_pass               http://127.0.0.1:8082;
            proxy_pass_request_body  off;
            proxy_set_header         Content-Length  "";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log  %%TESTDIR%%/body.log  body;

        location / {
            proxy_pass  http://127.0.0.1:8083;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return  403;
        }
    }

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        location / {
            return  200  "uri:$uri:";
        }
    }
}

EOC

$t->write_file('htpasswd', 'user:{PLAIN}secret' . "\n");
$t->run();

my $continue = qr/^HTTP\/1.1 100 Continue\x0d\x0a\x0d\x0a/;
my $s;

like(answer(post('/deny')), qr/^HTTP\/1.1 403 /, 'deny');
like(answer(post('/basic')), qr/^HTTP\/1.1 401 /, 'auth_basic');
like(answer(post('/request')), qr/^HTTP\/1.1 403 /, 'auth_request');

$s = post('/limit');
like(answer($s, $continue), qr/$continue$/, 'limit_req within the rate');
print $s '0123456789';
like(answer($s), qr/^HTTP\/1.1 200 /, 'limit_req within the rate - answer');
like(answer(post('/limit')), qr/^HTTP\/1.1 503 /, 'limit_req');

$s = post('/allowed');
like(answer($s, $continue), qr/$continue$/, 'allowed');
print $s '0123456789';
like(answer($s), qr!^HTTP/1.1 200 .*uri:/allowed:!s, 'allowed - answer');

like(answer(post('/deny', '0123456789')), qr/^HTTP\/1.1 403 /,
	'deny with the body');
like(answer(post('/whole', '0123456789')),
	qr!${continue}HTTP/1.1 200 .*uri:/whole:!s, 'allowed with the body');

$s = post('/page');
is(answer($s, $continue, 0.5), '', 'body read for the error page');
print $s '0123456789';
like(answer($s), qr!^HTTP/1.1 403 .*uri:/page:!s, 'error page');

$s = post('/changed');
like(answer($s, $continue), qr/$continue$/, 'error page with its own status');
print $s '0123456789';
like(answer($s), qr!^HTTP/1.1 200 .*uri:/changed:!s,
	'error page with its own status - answer');

$t->stop();

my $log = $t->read_file('body.log');

like($log, qr!^/allowed 0123456789$!m, 'whole body after the head');
like($log, qr!^/whole 0123456789$!m, 'whole body with the head');
unlike($log, qr!^/(?:deny|basic|request)!m, 'refused requests not passed');

sub post {
	my ($uri, $body) = @_;
	return http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Expect: 100-continue' . CRLF . 'Content-Length: 10' . CRLF
		. CRLF . ($body || ''), start => 1);
}

sub answer {
	my ($s, $until, $wait) = @_;
	my $got = '';

	$until = qr/<\/html>\x0d\x0a|uri:\S+:/ unless defined $until;

	while ($got !~ $until && IO::Select->new($s)->can_read($wait || 3)) {
		$s->sysread($got, 4096, length $got) or last;
	}

	log_in($got);
	return $got;
}
