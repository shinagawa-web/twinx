#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http access rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /get {
            limit_except get { deny all; }
        }

        location /mixed {
            limit_except Post dElEtE { deny all; }
        }
    }
}

EOF

$t->write_file('get', 'get');
$t->write_file('mixed', 'mixed');
$t->run();

like(request('GET', '/get'), qr/ 200 /, 'get allows GET');
like(request('HEAD', '/get'), qr/ 200 /, 'get allows HEAD');
like(request('POST', '/get'), qr/ 403 /, 'get refuses POST');
like(request('DELETE', '/get'), qr/ 403 /, 'get refuses DELETE');

like(request('POST', '/mixed'), qr/ 405 /, 'Post allows POST');
like(request('DELETE', '/mixed'), qr/ 405 /, 'dElEtE allows DELETE');
like(request('GET', '/mixed'), qr/ 403 /, 'Post refuses GET');
like(request('HEAD', '/mixed'), qr/ 403 /, 'Post refuses HEAD');

sub request {
	my ($method, $uri) = @_;
	my $r = http(<<EOF);
$method $uri HTTP/1.0
Host: localhost

EOF
	return (split /\r\n/, $r)[0] . ' ';
}
