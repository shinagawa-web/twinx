#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 rewrite cryptx/)
	->has_daemon('openssl')->plan(5)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        large_client_header_buffers 4 512;

        location / {
            return 200 "ok";
        }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->run();

my $s = Test::Nginx::HTTP3->new();

my $fields = pack("CC", 0, 0)
	. Test::Nginx::HTTP3::qpack($s, ':method', 'GET')
	. Test::Nginx::HTTP3::qpack($s, ':scheme', 'http')
	. Test::Nginx::HTTP3::qpack($s, ':path', '/')
	. Test::Nginx::HTTP3::qpack($s, ':authority', 'localhost')
	. Test::Nginx::HTTP3::qpack($s, 'x-long', 'x' x 600);

my $frame = pack("C", 1)
	. Test::Nginx::HTTP3::build_int(1000000)
	. $fields;

$s->raw_write($s->build_stream($frame, start => 1));

my $frames = $s->read(all => [{ type => 'RESET_STREAM' }]);
my ($reset) = grep { $_->{type} eq 'RESET_STREAM' } @$frames;

is($reset && $reset->{sid}, 0, 'large declared HEADERS length - stream reset');
is($reset && sprintf("0x%x", $reset->{code}), '0x107',
	'large declared HEADERS length - H3_EXCESSIVE_LOAD');

my $sid = $s->new_stream({ path => '/' }, 4);
$frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;

is($headers && $headers->{headers}{':status'}, 200,
	'large declared HEADERS length - next request');

$s = Test::Nginx::HTTP3->new();

$fields = pack("CC", 0, 0)
	. Test::Nginx::HTTP3::qpack($s, ':method', 'GET')
	. Test::Nginx::HTTP3::qpack($s, ':scheme', 'http')
	. Test::Nginx::HTTP3::qpack($s, ':path', '/')
	. Test::Nginx::HTTP3::qpack($s, ':authority', 'localhost');
$fields .= Test::Nginx::HTTP3::qpack($s, "x-h$_", 'v' x 100) for 10 .. 39;

$frame = pack("C", 1)
	. Test::Nginx::HTTP3::build_int(1000000)
	. $fields;

for (my $off = 0; $off < length($frame); $off += 900) {
	$s->raw_write($s->build_stream(substr($frame, $off, 900),
		start => 1, sid => 0, offset => $off));
}

$frames = $s->read(all => [{ sid => 0, fin => 1 }]);
($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;

is($headers && $headers->{headers}{':status'}, 400,
	'many small fields past the total - header too large');

$s = Test::Nginx::HTTP3->new();
$s->insert_literal('x-forwarded-groups', 'staff,' x 30);

$fields = pack("CC", 2, 0)
	. Test::Nginx::HTTP3::qpack($s, ':method', 'GET')
	. Test::Nginx::HTTP3::qpack($s, ':scheme', 'http')
	. Test::Nginx::HTTP3::qpack($s, ':path', '/')
	. Test::Nginx::HTTP3::qpack($s, ':authority', 'localhost')
	. pack("C", 0x80) x 15;

$frame = pack("C", 1)
	. Test::Nginx::HTTP3::build_int(1000000)
	. $fields;

$s->raw_write($s->build_stream($frame, start => 1));

$frames = $s->read(all => [{ sid => 0, fin => 1 }]);
($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;

is($headers && $headers->{headers}{':status'}, 400,
	'dynamic table references past the total - header too large');
