#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy slice map/)->plan(10);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $http_range $tag {
        bytes=0-3  "first";
        default    "other";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /media/ {
            slice 4;
            proxy_set_header Range $slice_range;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /changing/ {
            slice 4;
            proxy_set_header Range $slice_range;
            proxy_pass http://127.0.0.1:8081/changing/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / { }

        location /changing/ {
            alias %%TESTDIR%%/;
            etag off;
            add_header ETag $tag;
        }
    }
}

END

$t->write_file('t.bin', '0123456789abcdefghij');
$t->run();

my $r = http_get('/media/t.bin');
like($r, qr/^HTTP\/1\.1 200 /, 'whole');
like($r, qr/^Content-Length: 20\x0d/m, 'whole length');
like($r, qr/\x0d\x0a\x0d\x0a0123456789abcdefghij$/, 'whole body');

$r = range('/media/t.bin', 'bytes=6-13');
like($r, qr/^HTTP\/1\.1 206 /, 'range');
like($r, qr/^Content-Range: bytes 6-13\/20\x0d/m, 'range header');
like($r, qr/\x0d\x0a\x0d\x0a6789abcd$/, 'range body');

$r = range('/media/t.bin', 'bytes=17-');
like($r, qr/\x0d\x0a\x0d\x0ahij$/, 'range in last slice');

$r = http_get('/changing/t.bin');
like($r, qr/^HTTP\/1\.1 200 /, 'etag change status');
like($r, qr/\x0d\x0a\x0d\x0a0123$/, 'etag change sends first slice only');

$t->stop();

like($t->read_file('error.log'), qr/etag mismatch in slice response/,
	'etag change logged');

###############################################################################

sub range {
	my ($uri, $range) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: $range

EOF
}

###############################################################################
