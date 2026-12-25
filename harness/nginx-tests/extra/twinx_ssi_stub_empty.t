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

        location /200e { return 200 ""; }
        location /204 { return 204; }
        location /500e { error_page 500 /empty.html; return 500; }
        location /503e { error_page 503 /empty.html; return 503; }
        location /200 { return 200 TEXT; }
        location /500 { return 500 TEXT; }
    }
}

EOF

$t->write_file('empty.html', '');
$t->write_file('text.html', 'TEXT');
$t->write_file('silent.html', '<!--#set var="a" value="b" -->');

my @cases = (
	['/empty.html', 'STUB', 'empty file'],
	['/up/200e', 'STUB', 'empty upstream 200'],
	['/up/204', 'STUB', 'upstream 204'],
	['/up/500e', 'STUB', 'empty upstream 500'],
	['/up/503e', 'STUB', 'empty upstream 503'],
	['/none.html', 'STUB', 'file 404'],
	['/dead/', 'STUB', 'upstream down'],
	['/text.html', 'TEXT', 'file'],
	['/up/200', 'TEXT', 'upstream 200'],
	['/up/500', 'TEXT', 'upstream 500'],
	['/silent.html', '', 'page of commands only'],
);

for my $i (0 .. $#cases) {
	$t->write_file("p$i.html", '<!--#block name="s" -->STUB<!--#endblock -->'
		. "[<!--#include virtual=\"$cases[$i][0]\" stub=\"s\" -->]");
}

$t->run()->plan(scalar @cases);

for my $i (0 .. $#cases) {
	my (undef, $want, $name) = @{$cases[$i]};
	my ($body) = http_get("/p$i.html") =~ /\x0d\x0a\x0d\x0a(.*)/s;
	is($body, "[$want]", $name);
}
