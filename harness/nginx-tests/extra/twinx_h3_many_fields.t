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

        location / {
            return 200 "ok $http_x_last";
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        large_client_header_buffers 4 512;

        location / {
            return 200 "ok $http_x_last";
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

sub answer {
	my ($port, $body, @lines) = @_;
	my $s = Test::Nginx::HTTP3->new($port);
	my $fields = pack("CC", 0, 0);
	$fields .= Test::Nginx::HTTP3::qpack($s, @$_) for
		[':method', $body ? 'POST' : 'GET'], [':scheme', 'http'],
		[':path', '/'], [':authority', 'localhost'], @lines,
		['x-last', 'end'];
	my $frames = pack("C", 1)
		. Test::Nginx::HTTP3::build_int(length($fields)) . $fields;
	$frames .= pack("C", 0)
		. Test::Nginx::HTTP3::build_int(length($body)) . $body if $body;
	for (my $off = 0; $off < length($frames); $off += 900) {
		$s->raw_write($s->build_stream(substr($frames, $off, 900), sid => 0,
			offset => $off,
			$off + 900 < length($frames) ? (start => 1) : ()));
	}
	my $got = $s->read(all => [{ sid => 0, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$got;
	my $text = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$got;
	my $status = $headers ? $headers->{headers}{':status'} : 'none';
	return $status eq '200' ? "$status $text" : $status;
}

my @small = map { ['a', ''] } 1 .. 800;

is(answer(port(8980), '', map { ["x", 'v' x 34] } 1 .. 900), '200 ok end',
	'many fields - default buffers');
is(answer(port(8981), '', @small), '200 ok end', 'many fields - small buffers');
is(answer(port(8981), '', @small, ['x-utf', "\xff"]), '200 ok end',
	'many fields - not utf-8');
is(answer(port(8981), 'body', @small), '200 ok end', 'many fields - body');
is(answer(port(8981), '', @small, map { ['x-long', 'v' x 400] } 1 .. 3),
	400, 'many fields - over the total');
