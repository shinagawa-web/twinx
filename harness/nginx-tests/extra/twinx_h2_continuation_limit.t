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

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(5);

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

        http2 on;

        large_client_header_buffers 2 1k;

        location / {
            return 200;
        }
    }
}

EOF

$t->run();

is(block(0x4, 2, 600), 200, 'fields under the limit in continuation frames');
is(block(0x4, 4, 900), 'GOAWAY 11',
	'fields over the limit in continuation frames');
is(block(0x0, 4, 900), 'GOAWAY 11',
	'fields over the limit before the end of the header block');
is(block(0x0, 1, 1100), 'GOAWAY 11',
	'field over the buffer size before the end of the header block');
is(updates(), 200, 'table size updates past the limit in continuation frames');

sub block {
	my ($last, $n, $len) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $buf = frame(0x1, 0x1, "\x82\x86\x84\x41\x09localhost");

	for my $i (1 .. $n) {
		$buf .= frame(0x9, $i == $n ? $last : 0x0,
			Test::Nginx::HTTP2::hpack($s, "x-$i", 'a' x $len, mode => 2));
	}

	return answer($s, $buf);
}

sub updates {
	my $s = Test::Nginx::HTTP2->new();
	my $buf = frame(0x1, 0x1, "\x82\x86\x84\x41\x09localhost");
	$buf .= frame(0x9, 0x0, "\x20\x3f\xe1\x1f" x 250) for 1 .. 4;
	$buf .= frame(0x9, 0x4, "\x20");

	return answer($s, $buf);
}

sub answer {
	my ($s, $buf) = @_;

	$s->raw_write($buf);

	while (1) {
		my $frames = $s->read(wait => 2);
		my $frame = shift @$frames or last;

		return $frame->{headers}->{':status'}
			if $frame->{type} eq 'HEADERS';
		return 'GOAWAY ' . $frame->{code}
			if $frame->{type} eq 'GOAWAY';
	}

	return 'nothing';
}

sub frame {
	my ($type, $flags, $payload) = @_;
	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, 1) . $payload;
}
