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
	->has_daemon('openssl')->plan(4)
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

sub fields {
	my ($s, @lines) = @_;
	my $fields = pack("CC", 0, 0)
		. Test::Nginx::HTTP3::qpack($s, ':method', 'GET')
		. Test::Nginx::HTTP3::qpack($s, ':scheme', 'http')
		. Test::Nginx::HTTP3::qpack($s, ':path', '/')
		. Test::Nginx::HTTP3::qpack($s, ':authority', 'localhost');
	$fields .= Test::Nginx::HTTP3::qpack($s, @$_) for @lines;
	return $fields;
}

my @titles;

sub status {
	my ($length, @lines) = @_;
	my $s = Test::Nginx::HTTP3->new();
	my $fields = fields($s, @lines);
	my $frame = pack("C", 1)
		. Test::Nginx::HTTP3::build_int($length // length($fields))
		. $fields;
	for (my $off = 0; $off < length($frame); $off += 900) {
		my $last = $off + 900 >= length($frame);
		$s->raw_write($s->build_stream(substr($frame, $off, 900), sid => 0,
			offset => $off, defined $length || !$last ? (start => 1) : ()));
	}
	my $frames = $s->read(all => [{ sid => 0, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
	push @titles, $body =~ m{<title>(.*?)</title>} ? $1 : '';
	return $headers && $headers->{headers}{':status'};
}

my @long = map { ["x-long-$_", 'x' x 508] } 1 .. 4;

is(status(undef, ['x-Bad', 'v'], @long), 400, 'invalid field before the total');
is(status(undef, @long, ['x-Bad', 'v']), 400, 'invalid field after the total');
is(status(1000000, ['x-Bad', 'v'], @long), 400,
	'invalid field before the total - frame not complete');

is(join("\n", @titles), "400 Bad Request\n"
	. "400 Request Header Or Cookie Too Large\n400 Bad Request", 'error pages');
