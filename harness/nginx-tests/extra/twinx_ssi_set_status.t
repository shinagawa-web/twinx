#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi proxy rewrite/);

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

        location / {
            ssi on;
        }

        location /500 {
            return 500;
        }

        location /up/ {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /dead/ {
            proxy_pass http://127.0.0.1:8082/;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /200 { return 200 TEXT; }
        location /201 { return 201 TEXT; }
        location /302 { return 302 http://localhost/; }
        location /404 { return 404 TEXT; }
        location /500 { return 500 TEXT; }
        location /503 { return 503 TEXT; }
    }
}

EOF

$t->write_file('text.html', 'TEXT');
mkdir($t->testdir() . '/dir');

my @cases = (
	['/text.html', 'set', 'file 200'],
	['/dir', 'empty', 'file 301'],
	['/dir/', 'empty', 'file 403'],
	['/none.html', 'empty', 'file 404'],
	['/500', 'empty', 'return 500'],
	['/up/200', 'set', 'upstream 200'],
	['/up/201', 'set', 'upstream 201'],
	['/up/302', 'empty', 'upstream 302'],
	['/up/404', 'empty', 'upstream 404'],
	['/up/500', 'empty', 'upstream 500'],
	['/up/503', 'empty', 'upstream 503'],
	['/dead/', 'empty', 'upstream down'],
);

for my $i (0 .. $#cases) {
	my ($uri) = @{$cases[$i]};
	$t->write_file("p$i.html", "<!--#include virtual=\"$uri\" set=\"v\" -->"
		. '[<!--#echo var="v" default="none" -->]'
		. '<!--#if expr="$v" -->set<!--#else -->empty<!--#endif -->');
}

$t->run()->plan(scalar @cases);

for my $i (0 .. $#cases) {
	my (undef, $want, $name) = @{$cases[$i]};
	my ($body) = http_get("/p$i.html") =~ /\x0d\x0a\x0d\x0a(.*)/s;
	is($body, $want eq 'set' ? '[TEXT]set' : '[]empty', $name);
}
