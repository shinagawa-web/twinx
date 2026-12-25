#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no RLIMIT_FSIZE')
	if system('ulimit -f 128 2>/dev/null') != 0;

my $t = Test::Nginx->new()->has(qw/http proxy dav/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 32m;
    client_body_buffer_size 16k;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_log %%TESTDIR%%/body.log crit;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /large {
            client_body_buffer_size 256k;
            proxy_pass http://127.0.0.1:8081;
        }

        location /only {
            client_body_buffer_size 256k;
            client_body_in_file_only clean;
            proxy_pass http://127.0.0.1:8081;
        }

        location /put {
            client_body_buffer_size 256k;
            dav_methods PUT;
        }
    }
}

END

$t->plan(18);

{
	my $shell = $ENV{TEST_NGINX_BINARY} || $Test::Nginx::NGINX;
	my $limited = $t->testdir() . '/limited';
	$t->write_file('limited', "#!/bin/sh\nulimit -f 128\nexec $shell \"\$@\"\n");
	chmod 0755, $limited;
	local $SIG{XFSZ} = 'IGNORE';
	local $Test::Nginx::NGINX = $limited;
	$t->run();
}

my $file = qr!"\S+/client_body_temp/\d+"!;
my $large = qr/$file failed \(27: File too large\)/;

is_body($t, 'buffered', 'POST /', 100000, '', qr/pwrite\(\) $large/);
is_body($t, 'preread', 'POST /', 100000, 'x' x 10, qr/pwrite\(\) $large/);
is_body($t, 'one write', 'POST /only', 100000, '', qr/pwrite\(\) $large/);
is_body($t, 'gathered', 'POST /only', 100000, 'x' x 10,
	qr/pwritev\(\) $file has written only 65536 of 100000/);
is_body($t, 'gathered large', 'POST /large', 400000, 'x' x 10,
	qr/pwritev\(\) $file has written only 65536 of 262154/);
is_body($t, 'put', 'PUT /put', 100000, '', qr/pwrite\(\) $large/);
is_body($t, 'put gathered', 'PUT /put', 100000, 'x' x 10,
	qr/pwritev\(\) $file has written only 65536 of 100000/);
is_body($t, 'chunk', 'POST /only', 100000, undef, qr/pwrite\(\) $large/, 1);
is_body($t, 'chunks', 'POST /only', 100000, undef,
	qr/pwritev\(\) $file has written only 65536 of 100000/, 4);

sub is_body {
	my ($t, $name, $what, $size, $first, $re, $chunks) = @_;

	my $had = -s $t->testdir() . '/body.log' || 0;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	$s->autoflush(1);
	my $n = $size / ($chunks || 1);
	my $body = $chunks
		? (sprintf('%x', $n) . "\x0d\x0a" . 'x' x $n . "\x0d\x0a") x $chunks
			. "0\x0d\x0a\x0d\x0a"
		: 'x' x ($size - length $first);
	$s->syswrite("$what HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
		. "Connection: close\x0d\x0a"
		. ($chunks ? 'Transfer-Encoding: chunked' : "Content-Length: $size")
		. "\x0d\x0a\x0d\x0a" . ($first // ''));
	select undef, undef, undef, 0.2;
	print $s $body;

	my $got = do { local $/; local $SIG{ALRM} = sub { die "timeout\n" };
		alarm 8; my $r = <$s>; alarm 0; $r };

	like($got // '', qr/^HTTP\S+ 500 /, "$name status");
	like(substr($t->read_file('body.log'), $had), qr/^\S+ \S+ \[crit\] \S+ \*\d+ $re, client: /,
		"$name reason");
}
