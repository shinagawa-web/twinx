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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy rewrite map/)->plan(9);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $request_body $memory {
        ""       no;
        default  yes;
    }

    map $request_body_file $file {
        ""       no;
        default  yes;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;

        add_header  X-Seen  "$uri memory:$memory file:$file set:$a"  always;

        location /a {
            rewrite  ^/a(.*)  /b$1  last;
        }

        location /chain {
            set      $a  "${a}x";
            rewrite  ^/chain(.*)  /if$1  last;
        }

        location /if {
            set  $a  "${a}y";

            if ($request_method = POST) {
                rewrite  ^/if(.*)  /b$1  last;
            }
        }

        location /small {
            client_max_body_size  5;
            rewrite               ^/small(.*)  /b$1  last;
        }

        location /loop {
            rewrite  ^  /loop  last;
        }

        location /return {
            set      $a  "${a}x";
            rewrite  ^/return/no(.*)  /b$1  last;
            return   200  "returned";
        }

        location /b/file {
            client_body_in_file_only  clean;
            proxy_pass                http://127.0.0.1:8081;
        }

        location /b/memory {
            client_body_buffer_size  64k;
            proxy_pass               http://127.0.0.1:8081;
        }

        location /b/unbuffered {
            proxy_request_buffering  off;
            proxy_pass               http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return  200  "passed";
        }
    }
}

EOF

$t->run();

is(http1('/a/file', 10), '200 /b/file memory:no file:yes set:',
	'client_body_in_file_only');
is(http2('/a/file', 10), '200 /b/file memory:no file:yes set:',
	'client_body_in_file_only - HTTP/2');
is(http1('/a/memory', 40000), '200 /b/memory memory:yes file:no set:',
	'client_body_buffer_size');
is(http1('/chain/file', 10), '200 /b/file memory:no file:yes set:xy',
	'two moves');
is(http1('/chain/memory', 40000, 1), '200 /b/memory memory:yes file:no set:xy',
	'two moves - chunked');
like(http1('/small/file', 10), qr/^413 /, 'client_max_body_size - first');
like(http1('/loop', 10), qr/^500 /, 'cycle');
like(http1('/return/a', 10), qr!^200 /return/a .* set:x$!, 'return');

my $s = http('POST /a/unbuffered HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Content-Length: 10' . CRLF . CRLF . 'x' x 5, start => 1);
my $got = '';
$s->sysread($got, 4096) if IO::Select->new($s)->can_read(3);
like($got, qr!^HTTP/1.1 200 !, 'proxy_request_buffering');

sub http1 {
	my ($uri, $length, $chunked) = @_;
	my $body = 'x' x $length;
	my $got = http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF
		. ($chunked ? 'Transfer-Encoding: chunked' . CRLF . CRLF
			. sprintf('%x', $length) . CRLF . $body . CRLF
			. '0' . CRLF . CRLF
			: "Content-Length: $length" . CRLF . CRLF . $body));
	my ($status) = $got =~ m!^HTTP/1.1 (\d+)!;
	my ($seen) = $got =~ /^X-Seen: (.*?)\x0d$/mi;
	return ($status || 'none') . ' ' . ($seen || 'none');
}

sub http2 {
	my ($uri, $length) = @_;
	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ body => 'x' x $length, headers => [
		{ name => ':method', value => 'POST', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => $uri, mode => 2 },
		{ name => ':authority', value => 'localhost', mode => 2 },
		{ name => 'content-length', value => $length, mode => 2 } ]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return 'none' unless $frame;
	return $frame->{headers}->{':status'} . ' '
		. ($frame->{headers}->{'x-seen'} || 'none');
}
