#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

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

    proxy_force_ranges on;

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

        max_ranges 0;
    }
}

EOF

$t->write_file('body', '0123456789');
$t->run();

my $server = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalHost => '127.0.0.1',
	LocalPort => port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

my $s = get('/', start => 1);
my $upstream = answer($server, '0123456789');
my $r = http_end($s);
like($r, qr/^HTTP\/1.1 200 /, 'grpc without proxy_force_ranges');
is(http_content($r), '0123456789', 'grpc whole body');

$r = get('/proxy/body');
like($r, qr/^HTTP\/1.1 206 /, 'proxy with proxy_force_ranges');
is(http_content($r), '234', 'proxy range');

sub get {
	my ($uri, %extra) = @_;

	return http(<<EOF, %extra);
GET $uri HTTP/1.1
Host: localhost
Connection: close
Range: bytes=2-4

EOF
}

sub answer {
	my ($server, $body) = @_;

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
		{ name => 'content-length', value => length($body), mode => 2 },
	]}, $frame->{sid});
	$c->h2_body($body);

	return $c;
}
