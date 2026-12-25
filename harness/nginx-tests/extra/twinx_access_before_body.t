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
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_v2 proxy access auth_basic map rewrite/)->plan(18);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $uri $realm {
        default  closed;
        /open    off;
    }

    log_format  body  '$uri $request_body';

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082 http2;
        server_name  localhost;

        location / {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /deny {
            deny        all;
            proxy_pass  http://127.0.0.1:8081;
        }

        location /basic {
            auth_basic            $realm;
            auth_basic_user_file  $document_root/htpasswd;
            root                  %%TESTDIR%%;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /open {
            auth_basic            $realm;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /any {
            satisfy               any;
            deny                  all;
            auth_basic            closed;
            auth_basic_user_file  %%TESTDIR%%/htpasswd;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /page {
            deny        all;
            error_page  403  @page;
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

        access_log  %%TESTDIR%%/body.log  body;

        location / {
            proxy_pass  http://127.0.0.1:8083;
        }
    }

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;

        access_log  off;

        location / {
            return  200  "uri:$uri:";
        }
    }
}

EOC

$t->write_file('htpasswd', 'user:{PLAIN}right' . "\n");

$t->run();

my $part = 'Content-Length: 10';
my $right = $part . CRLF . basic('right');
my $wrong = $part . CRLF . basic('wrong');
my ($s, $got);

$s = post('/deny', $part, '01234');
like(answer($s), qr/ 403 /, 'deny');

print $s '56789' . get('/next');
like(answer($s), qr!uri:/next:!, 'deny - next request after the rest');

$s = post('/deny', $part, '0123456789' . get('/next'));
$got = answer($s, qr!uri:/next:!);
like($got, qr/ 403 /, 'deny - whole body');
like($got, qr!uri:/next:!, 'deny - next request after the whole body');

$s = post('/deny', 'Transfer-Encoding: chunked', '5' . CRLF . '01');
like(answer($s), qr/ 403 /, 'deny - part of a chunk');

$got = answer(post('/basic', $part, '01234'));
like($got, qr/ 401 /, 'auth_basic - no password');
like($got, qr/WWW-Authenticate: Basic realm="closed"/, 'auth_basic - realm');
like(answer(post('/basic', $wrong, '01234')), qr/ 401 /,
	'auth_basic - wrong password');

like(rest('/basic/right', $right), qr!uri:/basic/right:!,
	'auth_basic - right password');
like(rest('/open', $part), qr!uri:/open:!, 'auth_basic - off');

like(answer(post('/any', $part, '01234')), qr/ 401 /, 'satisfy any - refused');
like(rest('/any/right', $right), qr!uri:/any/right:!, 'satisfy any - passed');

like(rest('/page', $part), qr/X-Body: 0123456789/,
	'body read for the error page');

my $h = Test::Nginx::HTTP2->new(port(8082));
is(h2_status($h, $h->new_stream(
	{ headers => h2_post('/deny'), body => '01234', body_more => 1 })),
	403, 'http2 - deny');
is(h2_status($h, $h->new_stream({ path => '/next' })), 200,
	'http2 - next request');

undef $s;
undef $h;

$t->stop();

my $log = $t->read_file('body.log');

is_deeply([ $log =~ m!^(/\S+/right .*)$!mg ],
	[ '/basic/right 0123456789', '/any/right 0123456789' ],
	'whole body at the backend');
unlike($log, qr!^/(?:deny|basic|any) !m, 'refused requests not passed');

is(() = $t->read_file('error.log') =~ /access forbidden by rule/g, 5,
	'log - each refusal once');

sub basic {
	my ($password) = @_;
	return 'Authorization: Basic ' . encode_base64("user:$password", '');
}

sub get {
	my ($uri) = @_;
	return "GET $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF . CRLF;
}

sub post {
	my ($uri, $fields, $body) = @_;
	return http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. $fields . CRLF . CRLF . $body, start => 1);
}

sub rest {
	my ($uri, $fields) = @_;
	my $s = post($uri, $fields, '01234');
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
