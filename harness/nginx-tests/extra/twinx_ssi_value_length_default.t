#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http ssi/)->plan(7);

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
        ssi          on;

        location /255/ {
            ssi_value_length 255;
        }

        location /256/ {
            ssi_value_length 256;
        }
    }
}

EOF

mkdir($t->testdir() . '/255');
mkdir($t->testdir() . '/256');

my $error = '[an error occurred while processing the directive]';

$t->run();

is(value($t, '', 255), 'x' x 255, 'default, 255 bytes');
like(value($t, '', 256), qr/^\Q$error\E/, 'default, 256 bytes');
is(value($t, '255/', 255), 'x' x 255, 'length 255, 255 bytes');
like(value($t, '255/', 256), qr/^\Q$error\E/, 'length 255, 256 bytes');
is(value($t, '256/', 255), 'x' x 255, 'length 256, 255 bytes');
is(value($t, '256/', 256), 'x' x 256, 'length 256, 256 bytes');
like(value($t, '256/', 257), qr/^\Q$error\E/, 'length 256, 257 bytes');

sub value {
	my ($t, $dir, $length) = @_;
	my $value = 'x' x $length;
	$t->write_file("$dir$length.html", "<!--# set var=\"a\" value=\"$value\" -->"
		. '<!--# echo var="a" encoding="none" -->');
	return http_get("/$dir$length.html") =~ /\x0d\x0a\x0d\x0a(.*)\z/s
		? $1 : undef;
}
