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

my $t = Test::Nginx->new()->has(qw/http http_v2 rewrite/)->plan(5)
	->write_file_expand('nginx.conf', <<'EOF');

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
            return 200 "ok $http_x_last";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        http2 on;
        large_client_header_buffers 4 512;

        location / {
            return 200 "ok $http_x_last";
        }
    }
}

EOF

$t->run();

sub answer {
	my ($port, $body, $split, @lines) = @_;
	my $s = Test::Nginx::HTTP2->new($port);
	my @headers = map {{ name => $_->[0], value => $_->[1], mode => 2 }}
		[':method', $body ? 'POST' : 'GET'], [':scheme', 'http'],
		[':path', '/'], [':authority', 'localhost'], @lines,
		['x-last', 'end'];
	my $sid = $s->new_stream({ headers => \@headers,
		$split ? (continuation => $split) : (),
		$body ? (body => $body) : () });
	my $got = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($goaway) = grep { $_->{type} eq 'GOAWAY' } @$got;
	return "goaway $goaway->{code}" if $goaway;
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$got;
	my $text = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$got;
	my $status = $headers ? $headers->{headers}{':status'} : 'none';
	return $status eq '200' ? "$status $text" : $status;
}

my @small = map { ['a', ''] } 1 .. 800;

is(answer(port(8080), '', [16000, 16000], map { ["x", 'v' x 34] } 1 .. 900),
	'200 ok end', 'many fields - default buffers');
is(answer(port(8081), '', undef, @small), '200 ok end',
	'many fields - small buffers');
is(answer(port(8081), '', undef, @small, ['x-utf', "\xff"]), '200 ok end',
	'many fields - not utf-8');
is(answer(port(8081), 'body', undef, @small), '200 ok end',
	'many fields - body');
is(answer(port(8081), '', undef, @small,
	map { ['x-long', 'v' x 400] } 1 .. 3), 'goaway 11',
	'many fields - over the total');
