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

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc proxy/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_ignore_client_abort on;

    server {
        listen       127.0.0.1:8080;
        http2        on;
        server_name  localhost;

        location / {
            grpc_pass 127.0.0.1:8081;
        }

        location /proxy {
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->run();

my $server = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalHost => '127.0.0.1',
	LocalPort => port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

my $s = Test::Nginx::HTTP2->new();
my $sid = $s->new_stream({ method => 'POST', path => '/', body_more => 1 });
$s->h2_body('ping', { body_more => 1 });
my $upstream = accepted($server);
$s->h2_rst($sid, 8);
ok(closed($upstream), 'grpc call reset in the request body');

$s = Test::Nginx::HTTP2->new();
$sid = $s->new_stream({ method => 'POST', path => '/', body => 'ping' });
$upstream = accepted($server);
$s->h2_rst($sid, 8);
ok(closed($upstream), 'grpc call reset after the request body');

$s = http_get('/', start => 1);
$upstream = accepted($server);
close $s;
ok(closed($upstream), 'grpc client closed over HTTP/1');

$s = http_get('/proxy', start => 1);
$upstream = accepted($server);
close $s;
ok(!closed($upstream), 'proxy with proxy_ignore_client_abort');

sub accepted {
	my ($server) = @_;

	IO::Select->new($server)->can_read(5) or die "no connection\n";
	my $client = $server->accept() or die "no connection\n";
	IO::Select->new($client)->can_read(5) or die "no request\n";
	select undef, undef, undef, 0.3;
	$client->sysread(my $buf, 65536) or die "no request\n";

	return $client;
}

sub closed {
	my ($client) = @_;
	my $end = time() + 2;

	while ((my $left = $end - time()) > 0) {
		next unless IO::Select->new($client)->can_read($left);
		return 1 unless $client->sysread(my $buf, 65536);
	}

	return 0;
}
