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

my @kinds = (
	['control', "\x00\x04\x00"],
	['encoder', "\x02"],
	['decoder', "\x03"],
);

$t->plan(5 * @kinds + 2)->run();

is(streams(map { stream(2 + 4 * $_, $kinds[$_][1]) } 0 .. 2), 204, 'one of each');
is(streams(stream(2, '', 1)), 204, 'closed without a type');

foreach my $kind (@kinds) {
	my ($name, $data) = @$kind;
	my $open = stream(2, $data);
	my $end = "\x0f\x02" . chr(length($data)) . "\x00";
	my $reset = "\x04\x02\x00" . chr(length($data));

	is(streams(stream(2, $data, 1)), result(0x104), "$name closed");
	is(streams($open, $end), result(0x104), "$name closed later");
	is(streams($open, $reset), result(0x102), "$name reset");
	is(streams($open, stream(6, $data)), result(0x103), "$name twice");
	is(streams($open, stream(6, $data, 1)), result(0x103),
		"$name twice, closed");
}

sub result {
	return sprintf('close 0x%x stream error', shift);
}

sub stream {
	my ($sid, $data, $fin) = @_;
	return ($fin ? "\x0b" : "\x0a") . chr($sid) . chr(length($data)) . $data;
}

sub streams {
	my ($first, @rest) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, start_chain => 1);
	$s->{chained_buf}{3} = $first;
	$s->send_chain();
	$s->raw_write($_) foreach @rest;

	my $sid = $s->new_stream();
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 0.5);
	my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
	($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' }
		@{$s->read(all => [{ type => 'CONNECTION_CLOSE' }], wait => 0.5)}
		unless $close;
	return sprintf('close 0x%x %s', $close->{error}, $close->{phrase})
		if $close;
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}{':status'};
}
