#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_v2 proxy access auth_request rewrite/)->plan(15);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  body  '$uri $http_x_who $request_body';
    log_format  auth  '$uri $http_x_uri $http_content_length:$request_body:';

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082 http2;
        server_name  localhost;

        proxy_set_header  X-Who  $who;

        location / {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /forbidden {
            auth_request  /auth/403;
            proxy_pass    http://127.0.0.1:8081;
        }

        location /unauthorized {
            auth_request  /auth/401;
            proxy_pass    http://127.0.0.1:8081;
        }

        location /passed {
            auth_request      /auth/204;
            auth_request_set  $who  $upstream_http_x_user;
            proxy_pass        http://127.0.0.1:8081;
        }

        location /args {
            auth_request      /auth/204;
            auth_request_set  $args  $upstream_http_x_user;
            proxy_set_header  X-Who  $args;
            proxy_pass        http://127.0.0.1:8081;
        }

        location /all {
            allow         all;
            auth_request  /auth/403;
            proxy_pass    http://127.0.0.1:8081;
        }

        location /any {
            satisfy           any;
            deny              all;
            auth_request      /auth/204;
            auth_request_set  $who  $upstream_http_x_user;
            proxy_pass        http://127.0.0.1:8081;
        }

        location /auth/ {
            internal;
            proxy_pass               http://127.0.0.1:8083;
            proxy_pass_request_body  off;
            proxy_set_header         Content-Length  "";
            proxy_set_header         X-Uri  $request_uri;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log  %%TESTDIR%%/body.log  body;

        location / {
            proxy_pass  http://127.0.0.1:8084;
        }
    }

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        access_log  %%TESTDIR%%/auth.log  auth;

        location /auth/403 {
            return  403;
        }

        location /auth/401 {
            add_header  WWW-Authenticate  'Basic realm="auth"'  always;
            return      401;
        }

        location /auth/204 {
            add_header  X-User  user;
            return      204;
        }
    }

    server {
        listen       127.0.0.1:8084;
        server_name  localhost;

        access_log  off;

        location / {
            return  200  "uri:$uri:";
        }
    }
}

EOC

$t->run();

my ($s, $got);

$s = post('/forbidden');
like(answer($s), qr/ 403 /, 'auth_request 403');

print $s '56789' . get('/next');
like(answer($s), qr!uri:/next:!, 'next request after the rest');

$got = answer(post('/unauthorized'));
like($got, qr/ 401 /, 'auth_request 401');
like($got, qr/WWW-Authenticate: Basic realm="auth"/, 'auth_request 401 - field');

like(rest('/passed'), qr!uri:/passed:!, 'auth_request 204');
rest('/args');
like(answer(post('/all')), qr/ 403 /, 'allow and auth_request 403');
like(rest('/any'), qr!uri:/any:!, 'satisfy any - deny and auth_request 204');

my $h = Test::Nginx::HTTP2->new(port(8082));
is(h2_status($h, $h->new_stream(
	{ headers => h2_post('/forbidden/h2'), body => '01234', body_more => 1 })),
	403, 'http2 - auth_request 403');
is(h2_status($h, $h->new_stream({ path => '/next' })), 200,
	'http2 - next request');

$t->stop();

my $log = $t->read_file('body.log');

like($log, qr!^/passed user 0123456789$!m, 'auth_request 204 - whole body');
like($log, qr!^/args user 0123456789$!m, 'auth_request_set $args - whole body');
like($log, qr!^/any user 0123456789$!m, 'satisfy any - whole body');
unlike($log, qr!^/(?:forbidden|unauthorized|all)!m,
	'refused requests not passed');

my @auth = split /\n/, $t->read_file('auth.log');

is_deeply([ map { (split)[1] } @auth ],
	[ qw!/forbidden /unauthorized /passed /args /all /any /forbidden/h2! ],
	'auth location asked once for each request');
is(scalar(grep { !/ -:-:$/ } @auth), 0, 'no body in the auth request');

sub get {
	my ($uri) = @_;
	return "GET $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF . CRLF;
}

sub post {
	my ($uri) = @_;
	return http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Content-Length: 10' . CRLF . CRLF . '01234', start => 1);
}

sub rest {
	my ($uri) = @_;
	my $s = post($uri);
	select undef, undef, undef, 0.3;
	print $s '56789';
	return answer($s);
}

sub answer {
	my ($s, $until) = @_;
	my $got = '';

	$until = qr/\x0d\x0a\x0d\x0a.*(?:<\/html>\x0d\x0a|uri:\S+:)/s
		unless defined $until;

	while ($got !~ $until && IO::Select->new($s)->can_read(3)) {
		$s->sysread($got, 4096, length $got) or last;
	}

	log_in($got);
	return $got;
}

sub h2_post {
	my ($uri) = @_;
	return [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost' },
		{ name => 'content-length', value => '10' },
	];
}

sub h2_status {
	my ($s, $sid) = @_;
	my $frames = $s->read(all => [{ sid => $sid, type => 'HEADERS' }], wait => 3);
	my ($frame) = grep { $_->{type} eq 'HEADERS' && $_->{sid} == $sid } @$frames;
	return $frame ? $frame->{headers}->{':status'} : 'none';
}
