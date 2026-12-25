#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

use Time::HiRes qw/ time /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(3);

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
        keepalive_timeout 2s;

        location / {
            return 200;
        }
    }
}

EOC

$t->run();

my $request = "\x82\x86\x84\x41\x09localhost";

is(after_request(head(100000, 0xb, 0, 0), ('x') x 20), 'GOAWAY in time',
	'parts of a frame');
is(after_request((head(8, 0x6, 0, 0) . 'SEE-THIS') x 20), 'GOAWAY in time',
	'PING frames');
is(after_request(head(length $request, 0x1, 0x5, 3), split(//, $request)),
	'HEADERS 200', 'parts of a request');

sub after_request {
	my (@parts) = @_;

	my $s = Test::Nginx::HTTP2->new();
	$s->read(all => [{ sid => $s->new_stream(), fin => 1 }]);

	my $start = time();

	for my $part (@parts) {
		$s->raw_write($part);

		my $frames = $s->read(all => [{ type => 'GOAWAY' },
			{ sid => 3, fin => 1 }], wait => 0.3);

		for my $frame (@$frames) {
			return "HEADERS $frame->{headers}->{':status'}"
				if $frame->{type} eq 'HEADERS';
			next if $frame->{type} ne 'GOAWAY';

			my $passed = time() - $start;
			return 'GOAWAY in time' if $passed > 1 && $passed < 4;
			return "GOAWAY after $passed s";
		}
	}

	return 'nothing';
}

sub head {
	my ($len, $type, $flags, $sid) = @_;
	return substr(pack('N', $len), 1) . pack('CCN', $type, $flags, $sid);
}
