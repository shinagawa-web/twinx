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

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(21);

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

my $max = 16777215;
my $open = frame(0x1, 0x1, 1, "\x82\x86\x84\x41\x09localhost");

is(answer(head($max, 0x2, 0, 1)), 'GOAWAY 6', 'PRIORITY');
is(answer(head($max, 0x3, 0, 1)), 'GOAWAY 6', 'RST_STREAM');
is(answer(head($max, 0x4, 0, 0)), 'GOAWAY 6', 'SETTINGS');
is(answer(head($max, 0x4, 0x1, 0)), 'GOAWAY 6', 'SETTINGS ack');
is(answer(head(6, 0x4, 0x1, 0)), 'GOAWAY 6', 'SETTINGS ack of one setting');
is(answer(head(6, 0x4, 0, 1)), 'GOAWAY 1', 'SETTINGS of a stream');
is(answer(head($max, 0x5, 0x4, 1)), 'GOAWAY 1', 'PUSH_PROMISE');
is(answer(head($max, 0x6, 0, 0)), 'GOAWAY 6', 'PING');
is(answer(head($max, 0x8, 0, 0)), 'GOAWAY 6', 'WINDOW_UPDATE');
is(answer(head($max, 0x9, 0x4, 1)), 'GOAWAY 1', 'CONTINUATION');
is(answer($open . head($max, 0x6, 0, 0)), 'GOAWAY 1',
	'PING in a header block');

is(answer(head($max, 0x1, 0x5, 1)), 'nothing', 'HEADERS');
is(answer(head(1, 0x1, 0xd, 1)), 'GOAWAY 6', 'HEADERS of padding only');
is(answer(head(5, 0x1, 0x25, 1)), 'GOAWAY 6', 'HEADERS of priority only');
is(answer(head($max, 0x7, 0, 0)), 'nothing', 'GOAWAY');
is(answer(head(7, 0x7, 0, 0)), 'GOAWAY 6', 'GOAWAY too short');

is(answer(frame(0x6, 0, 0, 'SEE-THIS')), 'PING', 'PING of the right length');
is(answer(frame(0x4, 0, 0, pack('nN', 3, 100))), 'SETTINGS ack',
	'SETTINGS of the right length');
is(answer(head(6, 0x4, 0, 0)), 'nothing', 'SETTINGS to be continued');

my $request = frame(0x4, 0x1, 0, '') . frame(0x2, 0, 3, pack('NC', 0, 15))
	. frame(0x8, 0, 0, pack('N', 1)) . $open;

is(answer($request . frame(0x9, 0x4, 1, "\x40\x01a\x01b")), 'HEADERS 200',
	'request after frames of the right length');
is(answer(frame(0x3, 0, 1, pack('N', 8)) . frame(0x7, 0, 0, pack('NN', 0, 0))
	. frame(0x6, 0, 0, 'SEE-THIS')), 'PING',
	'RST_STREAM and GOAWAY of the right length');

sub answer {
	my ($buf) = @_;

	my $s = Test::Nginx::HTTP2->new();
	$s->raw_write($buf);

	my $frames = $s->read(all => [{ type => 'GOAWAY' }, { type => 'PING' },
		{ sid => 1, fin => 1 }], wait => 0.9);

	for my $frame (@$frames) {
		my $type = $frame->{type};
		return "$type $frame->{code}" if $type eq 'GOAWAY';
		return $type if $type eq 'PING';
		return "$type $frame->{headers}->{':status'}" if $type eq 'HEADERS';
	}

	return 'SETTINGS ack' if grep {
		$_->{type} eq 'SETTINGS' && $_->{flags} == 1 } @$frames;
	return 'nothing';
}

sub head {
	my ($len, $type, $flags, $sid) = @_;
	return substr(pack('N', $len), 1) . pack('CCN', $type, $flags, $sid);
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return head(length $payload, $type, $flags, $sid) . $payload;
}
