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

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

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
            return 204;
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

my @cases = (
	['settings', "\x04\x00", undef],
	['settings with values', "\x04\x05\x06\x44\x00\x21\x00", undef],
	['goaway, push id and unknown',
		"\x04\x00\x07\x01\x00\x0d\x01\x00\x21\x02ab", undef],
	['data first', "\x00\x01x", 0x10a],
	['push id first', "\x0d\x01\x00", 0x10a],
	['unknown first', "\x21\x01\x00", 0x10a],
	['type alone first', "\x21", 0x10a],
	['two settings', "\x04\x00\x04\x00", 0x105],
	['data', "\x04\x00\x00\x01x", 0x105],
	['headers', "\x04\x00\x01\x02\x00\x00", 0x105],
	['headers after unknown', "\x04\x00\x21\x02ab\x01", 0x105],
	['priority', "\x04\x00\x02", 0x105],
	['push promise', "\x04\x00\x05", 0x105],
	['ping', "\x04\x00\x06", 0x105],
	['window update', "\x04\x00\x08", 0x105],
	['continuation', "\x04\x00\x09", 0x105],
	['cancel push', "\x04\x00\x03", 0x108],
	['settings without a value', "\x04\x01\x06", 0x109],
	['settings with a short value', "\x04\x02\x06\x44", 0x109],
);

$t->plan(2 * @cases + 2)->run();

foreach my $case (@cases) {
	my ($name, $data, $code) = @$case;
	is(control($code, $data), result($code), $name);
	is(control($code, split //, $data), result($code), "$name, in pieces");
}

$t->stop();

my $log = $t->read_file('error.log');
unlike($log, qr/\[(warn|error|crit|alert|emerg)\]/, 'no error in log');
unlike($log, qr/\[(info|notice)\].*(http3|stream error)/i, 'no close in log');

sub result {
	my ($code) = @_;
	return defined $code ? sprintf('close 0x%x stream error', $code) : 204;
}

sub control {
	my ($code, @pieces) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, start_chain => 1);
	my $data = "\x00" . shift @pieces;
	$s->{chained_buf}{3} = "\x0a\x06" . chr(length($data)) . $data;
	$s->send_chain();

	my $offset = length($data);
	foreach my $piece (@pieces) {
		$s->raw_write($s->build_stream($piece, sid => 6, start => 1,
			offset => $offset));
		$offset += length($piece);
	}

	my $sid = $s->new_stream();
	my $frames = $s->read(all => [defined $code
		? { type => 'CONNECTION_CLOSE' } : { sid => $sid, fin => 1 }],
		wait => 2);
	my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
	return sprintf('close 0x%x %s', $close->{error}, $close->{phrase})
		if $close;
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}{':status'};
}
