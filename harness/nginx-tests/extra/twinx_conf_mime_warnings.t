#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http gzip ssi sub addition charset/)
	->plan(5);

my $d = $t->testdir();

$t->write_file_expand('mime.conf', <<'EOF');
gzip_types text/html Text/CSS;
gzip_types text/css a/b a/b;
ssi_types a/b *;
ssi_types a/b;
types {
    a/b x;
    c/d X x;
}
types {
    e/f x;
}
server {
    listen 127.0.0.1:8080;
    server_name localhost;
    charset_types TEXT/HTML;
    location / {
        sub_filter_types x/y x/y * x/y;
        addition_types * text/html;
        root %%TESTDIR%%;
    }
}
EOF

$t->write_file('plain.conf', <<'EOF');
gzip_types text/css text/plain;
ssi_types *;
types {
    text/html html htm;
    text/css css;
}
server {
    listen 127.0.0.1:8081;
    server_name localhost;
}
EOF

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    include mime.conf;
}

END

$t->write_file_expand('plain-nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    include plain.conf;
}

END

$t->write_file('f.x', 'SEE-THIS');

my $code = system("$Test::Nginx::NGINX -p $d/ -c nginx.conf -e test.log -t "
	. ">$d/test.out 2>&1");
my $out = $t->read_file('test.out');
$out =~ s/\Q$d\E\///g;
my @warned = $out =~ /\[warn\] (?:\d+#\d+: )?(.*)$/mg;

is($code, 0, 'duplicates do not refuse the configuration');
is(join("\n", @warned), join("\n",
	'duplicate MIME type "text/html" in mime.conf:1',
	'duplicate MIME type "text/css" in mime.conf:2',
	'duplicate MIME type "a/b" in mime.conf:2',
	'duplicate extension "x", content type: "c/d",'
		. ' previous content type: "a/b" in mime.conf:7',
	'duplicate extension "x", content type: "c/d",'
		. ' previous content type: "c/d" in mime.conf:7',
	'duplicate extension "x", content type: "e/f",'
		. ' previous content type: "c/d" in mime.conf:10',
	'duplicate MIME type "text/html" in mime.conf:15',
	'duplicate MIME type "x/y" in mime.conf:17'),
	'warnings, lines and order');

$code = system("$Test::Nginx::NGINX -p $d/ -c plain-nginx.conf -e plain.log -t "
	. ">$d/plain.out 2>&1");
is($code, 0, 'no duplicates, accepted');
unlike($t->read_file('plain.out'), qr/\[warn\]/, 'no duplicates, no warning');

unlink "$d/nginx.pid";

$t->run();

like(http_get('/f.x'), qr/^Content-Type: e\/f\x0d?$/m,
	'duplicate extension, last content type');
