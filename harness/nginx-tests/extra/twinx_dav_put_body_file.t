#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http dav proxy mirror rewrite/)->plan(40);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_body_buffer_size 1k;

    log_format seen $uri:$status:$request_length;
    access_log %%TESTDIR%%/seen.log seen;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            dav_methods PUT;
            dav_access group:rw all:r;
        }

        location /on/ {
            client_body_in_file_only on;
            dav_methods PUT;
            create_full_put_path on;
        }

        location /kept/ {
            client_body_in_file_only on;
            dav_methods PUT;
        }

        location /mirrored/ {
            client_body_in_file_only on;
            mirror /mirror;
            dav_methods PUT;
            create_full_put_path on;
        }

        location = /mirror {
            internal;
            proxy_pass http://127.0.0.1:8080/copy/f;
        }

        location /copy/ {
            dav_methods PUT;
            create_full_put_path on;
        }

        location /passed/ {
            error_page 500 = /pass;
            dav_methods PUT;
        }

        location = /pass {
            proxy_method PUT;
            proxy_pass http://127.0.0.1:8080/copy/passed;
        }
    }
}

EOF

my $d = $t->testdir();
mkdir "$d/$_" for qw/ dir kept kept.d /;

$t->run();

my $big = join '', map { sprintf "%07d\n", $_ } 1 .. 4000;
my $other = reverse $big;
my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';

like(put('/f', $big), qr/ 201 .*^Location: \S*\/f\x0d?$/ms, 'created');
is(content($t, 'f'), $big, 'content');
is(mode($t, 'f'), '0664', 'mode');
is(left($t), 0, 'nothing left');

like(put('/f', $other, "Date: $date"), qr/ 204 /, 'replaced');
is(content($t, 'f'), $other, 'replaced content');
is((stat "$d/f")[9], 1420070400, 'time');
is(left($t), 0, 'nothing left of replaced');

like(chunked('/chunked', $big), qr/ 201 /, 'chunked');
is(content($t, 'chunked'), $big, 'chunked content');
is(left($t), 0, 'nothing left of chunked');

like(put('/small', 'small', "Date: $date"), qr/ 201 /, 'small');
is(content($t, 'small'), 'small', 'small content');
is(mode($t, 'small'), '0664', 'small mode');
is((stat "$d/small")[9], 1420070400, 'small time');
like(put('/empty', ''), qr/ 201 /, 'empty');
is(content($t, 'empty'), '', 'empty content');
is(left($t), 0, 'nothing left of small');

for my $body ($big, 'small') {
	like(put('/on/a/f', $body), qr/ 20[14] /, 'in file only');
	is(content($t, 'on/a/f'), $body, 'in file only content');
	is(mode($t, 'on/a/f'), '0600', 'in file only mode');
	is(left($t), 0, 'nothing left of in file only');
}

like(put('/none/f', $big), qr/ 500 /, 'no directory');
like(put('/dir', $big), qr/ 409 /, 'directory');
is(left($t), 0, 'nothing left of failed');

like(put('/kept/none/f', $big), qr/ 500 /, 'in file only no directory');
like(put('/kept', $big), qr/ 409 /, 'in file only directory');
like(put('/kept/', $big), qr/ 409 /, 'in file only collection');
is(left($t), 0, 'nothing left of in file only failed');

like(put('/mirrored/f', $big), qr/ 201 /, 'mirrored');
is(content($t, 'mirrored/f'), $big, 'mirrored content');
is(content($t, 'copy/f'), $big, 'mirror content');

like(put('/passed/none/f', $big), qr/ 201 /, 'passed after error');
is(content($t, 'copy/passed'), $big, 'passed content');
is(left($t), 0, 'nothing left at end');

$t->stop();

my ($length) = $t->read_file('seen.log') =~ /^\/chunked:201:(\d+)$/m;
cmp_ok($length, '>', length $big, 'request length');

sub put {
	my ($uri, $body, $header) = @_;
	my $length = length $body;
	$header = defined $header ? "$header\n" : '';
	return http(<<EOF . $body);
PUT $uri HTTP/1.1
Host: localhost
Connection: close
${header}Content-Length: $length

EOF
}

sub chunked {
	my ($uri, $body) = @_;
	my $size = sprintf '%x', length $body;
	return http(<<EOF . "$size\r\n$body\r\n0\r\n\r\n");
PUT $uri HTTP/1.1
Host: localhost
Connection: close
Transfer-Encoding: chunked

EOF
}

sub content {
	my ($t, $name) = @_;
	return -f $t->testdir() . "/$name" ? $t->read_file($name) : undef;
}

sub mode {
	my ($t, $name) = @_;
	my @stat = stat $t->testdir() . "/$name";
	return @stat ? sprintf '%04o', $stat[2] & 07777 : undef;
}

sub left {
	my ($t) = @_;
	my $n;
	for (1 .. 50) {
		$n = () = glob $t->testdir() . '/client_body_temp/*';
		last if $n == 0;
		select undef, undef, undef, 0.02;
	}
	return $n;
}
