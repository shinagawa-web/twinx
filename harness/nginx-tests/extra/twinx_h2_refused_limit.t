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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/)->plan(4);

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
        server_name  localhost;

        http2_max_concurrent_streams 10;

        location / {
            proxy_pass http://127.0.0.1:8082;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        http2_max_concurrent_streams 200;

        location / {
            proxy_pass http://127.0.0.1:8082;
        }
    }
}

EOF

$t->run();

is(refused(8080, 10, 101), '101 refused', '10, 101 refused streams');
is(refused(8080, 10, 102), '101 refused, GOAWAY 0 223',
	'10, 102 refused streams');
is(refused(8081, 200, 201), '201 refused', '200, 201 refused streams');
is(refused(8081, 200, 202), '201 refused, GOAWAY 0 803',
	'200, 202 refused streams');

sub refused {
	my ($port, $held, $n) = @_;
	my $s = Test::Nginx::HTTP2->new(port($port));

	$s->read(all => [{ type => 'SETTINGS' }], wait => 1);

	$s->start_chain();
	$s->new_stream({ method => 'POST', body_more => 1 }) for 1 .. $held;
	$s->new_stream() for 1 .. $n;
	$s->h2_ping('SEE-THIS');
	$s->send_chain();

	my @frames;
	while (my @more = @{$s->read(all => [{ type => 'PING' }], wait => 3)}) {
		push @frames, @more;
		last if grep { $_->{type} eq 'PING' } @more;
	}

	my $resets = grep { $_->{type} eq 'RST_STREAM' && $_->{code} == 7 }
		@frames;

	return join ', ', "$resets refused",
		map { "GOAWAY $_->{code} $_->{last_sid}" }
		grep { $_->{type} eq 'GOAWAY' } @frames;
}
