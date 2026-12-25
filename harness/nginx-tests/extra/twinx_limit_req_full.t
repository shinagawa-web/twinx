#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http limit_req/)->plan(7);

$t->todo_alerts();

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $arg_k  zone=full:32k  rate=1r/m;
    limit_req_status  429;

    add_header  X-Limit  $limit_req_status  always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            limit_req  zone=full;
        }

        location /dry {
            limit_req  zone=full;
            limit_req_dry_run  on;
        }
    }
}

END

$t->write_file('index.html', 'ok');
$t->write_file('dry', 'ok');
$t->run();

my $long = 'l' x 3000;

my $filled = keys_of(map { "k$_" } 1 .. 600);
is(() = $filled =~ /200 OK/g, 600, 'new keys pass in a full zone');

like(keys_of($long), qr/ 429 .*X-Limit: REJECTED\x0d/s, 'no room for a long key');
like($t->read_file('error.log'),
	qr/\[alert\] \d+#\d+: could not allocate node in limit_req zone "full"$/m,
	'no room logged');
unlike($t->read_file('error.log'), qr/limiting requests/, 'no excess logged');
like(http_get("/dry?k=$long"), qr/200 OK.*X-Limit: REJECTED_DRY_RUN\x0d/s,
	'no room in a dry run');

my $kept = keys_of(map { "k$_" } 501 .. 600);
is(() = $kept =~ / 429 /g, 100, 'other keys are kept');
like(keys_of('new'), qr/200 OK/, 'short key passes');

sub keys_of {
	my @keys = @_;
	my $last = pop @keys;
	return http(join('', map {
		"GET /?k=$_ HTTP/1.1\nHost: localhost\n\n"
	} @keys) . "GET /?k=$last HTTP/1.1\nHost: localhost\nConnection: close\n\n");
}
