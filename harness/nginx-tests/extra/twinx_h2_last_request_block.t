#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    http2 on;

    server {
        listen       127.0.0.1:8080;
        keepalive_requests 1;
        location / { return 200; }
    }

    server {
        listen       127.0.0.1:8081;
        keepalive_time 100ms;
        location / { return 200; }
    }

    server {
        listen       127.0.0.1:8082;
        keepalive_timeout 0;
        location / { return 200; }
    }

    server {
        listen       127.0.0.1:8083;
        location / { return 200; }
    }

    server {
        listen       127.0.0.1:8084;
        keepalive_requests 1;
        client_header_timeout 1s;
        location / { return 200; }
    }
}

EOF

$t->run();

my $answered = 'GOAWAY 0, HEADERS 200, closed';

is(split_block($t, 8080), $answered, 'keepalive_requests');
is(split_block($t, 8081), $answered, 'keepalive_time');
is(split_block($t, 8082), $answered, 'keepalive_timeout 0');
is(split_block($t, 8083, 1), $answered, 'reload');

my ($got, $took) = endless_block(8084);
is($got, 'GOAWAY 0, RST_STREAM 1, closed', 'block without an end');
cmp_ok($took, '>', 0.7, 'closed after client_header_timeout');

sub split_block {
	my ($t, $port, $reload) = @_;

	my $s = start($port);
	select undef, undef, undef, 0.3;
	$t->reload() if $reload;
	select undef, undef, undef, 0.4;
	$s->raw_write(frame(0x9, 0x4, "\x01\x09localhost"));
	return seen($s);
}

sub endless_block {
	my ($port) = @_;

	my $s = start($port);
	my $begun = time();
	my $got = seen($s);
	return ($got, time() - $begun);
}

sub start {
	my ($port) = @_;

	my $s = Test::Nginx::HTTP2->new(port($port));
	select undef, undef, undef, 0.3;
	$s->raw_write(frame(0x1, 0x1, "\x82\x86\x84"));
	return $s;
}

sub seen {
	my ($s) = @_;

	my $frames = $s->read(all => [{ type => 'NONE' }], wait => 3);
	my @seen = map {
		$_->{type} eq 'HEADERS' ? "HEADERS $_->{headers}{':status'}"
			: "$_->{type} $_->{code}"
	} grep { $_->{type} =~ /^(HEADERS|GOAWAY|RST_STREAM)$/ } @$frames;
	my $closed = IO::Select->new($s->{socket})->can_read(0.1)
		&& !$s->{socket}->sysread(my $buf, 1);
	return join ', ', @seen, $closed ? 'closed' : 'open';
}

sub frame {
	my ($type, $flags, $payload) = @_;

	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, 1) . $payload;
}
