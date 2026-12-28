#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_v2 http_v3 proxy rewrite cryptx/)
	->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        http2 on;

        add_header  X-Uri  $uri  always;

        rewrite  ^/server  /small/server;

        location / {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /small {
            client_max_body_size  5;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /page {
            client_max_body_size  5;
            error_page            413  =200  /too_large;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /too_large {
            return  200  "large";
        }

        location /own {
            client_max_body_size  5;
            error_page            413  =200  /own/page;
            return                200  "own";
        }

        location /last {
            rewrite  ^/last(.*)  $1  last;
        }

        location /try {
            try_files  /none  /small/try;
        }

        location /named {
            try_files  /none  @named;
        }

        location @named {
            client_max_body_size  5;
            proxy_pass            http://127.0.0.1:8081;
        }

        location /index/ {
            index  /small/index;
        }

        location /accel {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /unread {
            error_page  403  =200  /small/unread;
            return      403;
        }

        location /taken {
            proxy_pass  http://127.0.0.1:8081;
        }

        location /static {
            error_page  412  =200  /own/static;
        }

        location /read {
            error_page              404  =200  /small/read;
            proxy_intercept_errors  on;
            proxy_pass              http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return  200  "passed";
        }

        location /accel {
            add_header  X-Accel-Redirect  /small/accel;
            return      204;
        }

        location /taken {
            add_header  X-Accel-Redirect  /own/taken;
            return      204;
        }

        location /read {
            return  404;
        }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

chmod 0755, $d;
mkdir "$d/index";
mkdir "$d/small";
$t->write_file('small/index', 'index');
$t->write_file('static', 'static');

my @cases = (
	['/last/small', 413, 413, '/small'],
	['/last/other', 200, 200, '/other'],
	['/last/page', 200, 200, '/too_large'],
	['/server', 413, 413, '/small/server'],
	['/try', 413, 413, '/small/try'],
	['/named', 200, 200, '/named'],
	['/index/', 413, 413, '/small/index'],
	['/accel', 413, 413, '/small/accel'],
	['/read', 413, 413, '/small/read'],
	['/unread', 413, 413, '/small/unread'],
	['/own', 200, 413, '/own/page'],
	['/taken', 413, 413, '/own/page'],
);

$t->plan(3 * @cases + 4)->run();

for my $case (@cases) {
	my ($uri, $http1, $other, $last) = @$case;
	is(http1($uri, 10), "$http1 $last", "HTTP/1.1 $uri");
	is(multiplexed(2, $uri, 10), "$other $last", "HTTP/2 $uri");
	is(multiplexed(3, $uri, 10), "$other $last", "HTTP/3 $uri");
}

is(http1('/last/small', 5), '200 /small', 'HTTP/1.1 at the limit');
is(multiplexed(2, '/last/small', 5), '200 /small', 'HTTP/2 at the limit');

like(http('POST /last/small HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Content-Length: 10' . CRLF . CRLF . 'x' x 10),
	qr/^HTTP\/1.1 413 .*Connection: close/s, 'connection closed');

like(http('GET /static HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'If-Match: "none"' . CRLF . 'Connection: close' . CRLF
	. 'Content-Length: 10' . CRLF . CRLF . 'x' x 10),
	qr!^HTTP/1.1 412 .*X-Uri: /own/static!s, 'discarded body');

sub http1 {
	my ($uri, $length) = @_;
	my $got = http("POST $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF . "Content-Length: $length" . CRLF
		. CRLF . 'x' x $length);
	my ($status) = $got =~ m!^HTTP/1.1 (\d+)!;
	my ($last) = $got =~ /^X-Uri: (\S+)/mi;
	return ($status || 'none') . ' ' . ($last || 'none');
}

sub multiplexed {
	my ($version, $uri, $length) = @_;
	my $s = $version == 2
		? Test::Nginx::HTTP2->new() : Test::Nginx::HTTP3->new();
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
		. ($frame->{headers}->{'x-uri'} || 'none');
}
