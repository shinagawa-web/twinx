#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;

        location / {
            return 200;
        }
    }
}

EOC

$t->run();

my $get = "\x82\x86\x84\x41\x09localhost";
my $request = frame(0x1, 0x5, 1, $get);
my $payload = 'x' x 100000;

is(answer(pieces(frame(0x4d, 0xff, 0, $payload)), $request), 'HEADERS 200',
	'request after an unknown frame in pieces');
is(answer(pieces(frame(0x7, 0, 0, "\0" x 8 . $payload)), $request),
	'HEADERS 200', 'request after GOAWAY in pieces');
is(answer(frame(0xa, 0, 1, 'SEE-THIS') . frame(0xff, 0, 0, '') . $request),
	'HEADERS 200', 'request after two unknown frames in one write');
is(answer(frame(0x1, 0x1, 1, $get) . frame(0x4d, 0, 1, 'SEE-THIS')),
	'GOAWAY 1', 'unknown frame in a header block');
is(answer(frame(0x1, 0x1, 1, $get) . head(100000, 0x4d, 0, 1)), 'GOAWAY 1',
	'head of an unknown frame in a header block');
is(answer(head(100000, 0x7, 0, 1) . "\0" x 8), 'GOAWAY 1',
	'GOAWAY of a stream before its end');

sub pieces {
	my ($buf) = @_;
	return unpack('(a9000)*', $buf);
}

sub answer {
	my (@pieces) = @_;

	my $s = Test::Nginx::HTTP2->new();

	for my $piece (@pieces) {
		$s->raw_write($piece);
		select undef, undef, undef, 0.02 if @pieces > 1;
	}

	my $first;

	while (my ($frame) = @{$s->read()}) {
		my $type = $frame->{type};
		$first //= "$type $frame->{code}" if $type eq 'GOAWAY';
		$first //= "$type $frame->{headers}->{':status'}"
			if $type eq 'HEADERS';
		last if $type eq 'GOAWAY'
			|| $frame->{sid} == 1 && $frame->{flags} & 1;
	}

	return $first // 'nothing';
}

sub head {
	my ($len, $type, $flags, $sid) = @_;
	return substr(pack('N', $len), 1) . pack('CCN', $type, $flags, $sid);
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return head(length $payload, $type, $flags, $sid) . $payload;
}
