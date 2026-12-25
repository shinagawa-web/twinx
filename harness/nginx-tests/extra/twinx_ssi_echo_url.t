#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(4);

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
    }
}

EOF

$t->write_file('t.html',
	'[<!--#echo var="http_x_value" encoding="url" -->]');

$t->run();

is(echo(join '', map { chr } 0x21 .. 0x2f), '[!%22%23$%25&%27()*+,-./]',
	'before the digits');
is(echo(join '', map { chr } 0x30 .. 0x40), '[0123456789:;%3C=%3E?@]',
	'digits and after');
is(echo(join '', map { chr } 0x41 .. 0x60),
	'[ABCDEFGHIJKLMNOPQRSTUVWXYZ[%5C]%5E_%60]', 'upper case and after');
is(echo('a ' . join '', map { chr } 0x61 .. 0x7e),
	'[a%20abcdefghijklmnopqrstuvwxyz%7B%7C%7D~]', 'space, lower case and after');

sub echo {
	my ($value) = @_;
	my $r = http(<<EOF);
GET /t.html HTTP/1.0
Host: localhost
X-Value: $value

EOF
	return $r =~ /\x0d\x0a\x0d\x0a(.*)/s ? $1 : $r;
}
