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
	->has(qw/http http_v2 proxy limit_conn limit_req rewrite/)->plan(18);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_conn_zone  $server_port  zone=conn:1m;
    limit_req_zone   $uri          zone=req:1m  rate=1r/m;

    log_format  limits  '$uri $status $limit_conn_status $limit_req_status';

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082 http2;
        server_name  localhost;

        access_log  %%TESTDIR%%/limits.log  limits;

        location / {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /conn {
            limit_conn  conn  1;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /req {
            limit_req   zone=req;
            limit_conn  conn  1;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /page {
            limit_req   zone=req;
            error_page  503  @page;
            proxy_pass  http://127.0.0.1:8081;
        }

        location @page {
            add_header  X-Body  $request_body  always;
            proxy_pass  http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log  off;

        location / {
            return  200  "uri:$uri:";
        }
    }
}

EOC

$t->run();

my ($s, $h, $got);

$s = post('/conn/first', 'Content-Length: 10', '01234');
select undef, undef, undef, 0.3;

$h = post('/conn/second', 'Content-Length: 10', '01234');
like(answer($h), qr/ 503 /, 'place held while the body is read');

print $h '56789' . get('/next');
like(answer($h), qr!uri:/next:!, 'next request after the rest of the body');

$h = post('/conn/whole', 'Content-Length: 10', '0123456789' . get('/next'));
$got = answer($h, qr!uri:/next:!);
like($got, qr/ 503 /, 'refused with the whole body');
like($got, qr!uri:/next:!, 'next request after the whole body');

$h = post('/conn/chunked', 'Transfer-Encoding: chunked', '5' . CRLF . '01');
like(answer($h), qr/ 503 /, 'refused with a part of a chunk');

print $h '234' . CRLF . '0' . CRLF . CRLF . get('/next');
like(answer($h), qr!uri:/next:!, 'next request after the last chunk');

print $s '56789';
like(answer($s), qr!uri:/conn/first:!, 'first request served');

print $s post_text('/conn/again', 'Content-Length: 1', 'x');
like(answer($s), qr!uri:/conn/again:!, 'place given back');

$s = post('/req', 'Content-Length: 1', 'x');
like(answer($s), qr!uri:/req:!, 'request within the rate');

$s = post('/req', 'Content-Length: 10', '01234');
like(answer($s), qr/ 503 /, 'request beyond the rate');

print $s '56789' . get('/next');
like(answer($s), qr!uri:/next:!, 'next request after one beyond the rate');

$s = post('/page', 'Content-Length: 1', 'x');
answer($s);

$s = post('/page', 'Content-Length: 10', '01234');
select undef, undef, undef, 0.3;
print $s '56789';
like(answer($s), qr/X-Body: 0123456789/, 'body read for the error page');

my $first = Test::Nginx::HTTP2->new(port(8082));
my $sid = $first->new_stream(
	{ headers => h2_post('/conn/h2first'), body => '01234', body_more => 1 });
select undef, undef, undef, 0.3;

my $second = Test::Nginx::HTTP2->new(port(8082));
is(h2_status($second, $second->new_stream(
	{ headers => h2_post('/conn/h2second'), body => '01234', body_more => 1 })),
	503, 'http2 - place held while the body is read');
is(h2_status($second, $second->new_stream({ path => '/next' })), 200,
	'http2 - next request');

$first->h2_body('56789');
is(h2_status($first, $sid), 200, 'http2 - first request served');

$t->stop();

my $log = $t->read_file('limits.log');

like($log, qr!^/conn/first 200 PASSED -$!m, 'log - place held');
is_deeply([ $log =~ m!^(/conn/(?:second|whole|chunked|h2second) .*)$!mg ],
	[ map { "/conn/$_ 503 REJECTED -" } qw/ second whole chunked h2second / ],
	'log - limit_conn refused');
is_deeply([ $log =~ m!^(/req .*)$!mg ],
	[ '/req 200 PASSED PASSED', '/req 503 - REJECTED' ], 'log - limit_req');

sub get {
	my ($uri) = @_;
	return "GET $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF . CRLF;
}

sub post_text {
	my ($uri, $framing, $body) = @_;
	return "POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. $framing . CRLF . CRLF . $body;
}

sub post {
	return http(post_text(@_), start => 1);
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
