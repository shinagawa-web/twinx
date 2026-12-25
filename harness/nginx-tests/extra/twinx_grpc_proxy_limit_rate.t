#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end http_content /;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc proxy/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_limit_rate 4k;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            grpc_pass 127.0.0.1:8081;
        }

        location /proxy/ {
            proxy_pass http://127.0.0.1:8082/;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;
    }
}

EOF

my $size = 24000;

$t->write_file('body', 'x' x $size);
$t->run();

my $server = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalHost => '127.0.0.1',
	LocalPort => port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

my $start = time();
my $s = http_get('/', start => 1);
my $upstream = answer($server, $size);
is(length(http_content(http_end($s))), $size, 'grpc body');
cmp_ok(time() - $start, '<', 3, 'grpc without proxy_limit_rate');

$start = time();
is(length(http_content(http_get('/proxy/body'))), $size, 'proxy body');
cmp_ok(time() - $start, '>', 3, 'proxy with proxy_limit_rate');

sub answer {
	my ($server, $size) = @_;

	IO::Select->new($server)->can_read(5) or die "no connection\n";
	my $client = $server->accept() or die "no connection\n";
	$client->sysread(my $buf, 24) == 24 or die "no preface\n";

	my $c = Test::Nginx::HTTP2->new(1, socket => $client,
		pure => 1, preface => '');
	my $frames = $c->read(all => [{ type => 'HEADERS' }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;

	$c->h2_settings(0);
	$c->h2_settings(1);

	$c->new_stream({ body_more => 1, headers => [
		{ name => ':status', value => '200', mode => 0 },
		{ name => 'content-type', value => 'application/grpc', mode => 2 },
		{ name => 'x-accel-buffering', value => 'yes', mode => 2 },
	]}, $frame->{sid});
	$c->h2_body('x' x ($size / 2), { body_more => 1 });
	$c->h2_body('x' x ($size / 2));

	return $c;
}
