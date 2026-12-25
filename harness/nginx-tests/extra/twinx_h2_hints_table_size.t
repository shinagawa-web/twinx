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

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    http2 on;
    early_hints 1;

    server {
        listen       127.0.0.1:8080;
        location / { proxy_pass http://127.0.0.1:8081; }
    }
}

EOF

$t->run_daemon(\&backend, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my $s = Test::Nginx::HTTP2->new();
is(blocks($s, '/1'), '103, 200', 'no table size');

$s->h2_settings(0, 0x1 => 0);
is(blocks($s, '/1'), 'update 103, 200', 'one 103');
is(blocks($s, '/1'), '103, 200', 'next request');

$s->h2_settings(0, 0x1 => 4096);
is(blocks($s, '/3'), 'update 103, 103, 103, 200', 'several 103');

$s->h2_settings(0, 0x1 => 0);
is(blocks($s, '/0'), 'update 200', 'no 103');

$s = Test::Nginx::HTTP2->new(port(8080), pure => 1);
$s->h2_settings(0, 0x1 => 0, 0x1 => 4096);
is(blocks($s, '/3'), 'update 103, 103, 103, 200', 'first settings');

sub blocks {
	my ($s, $path) = @_;

	my $sid = $s->new_stream({ path => $path });
	my @seen;

	while (@seen < 9) {
		my $frames = $s->read(all => [{ type => 'HEADERS' }]);
		my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
		last unless $frame && $frame->{sid} == $sid;
		my $update = (ord($s->{headers}) & 0xe0) == 0x20;
		my $status = $frame->{headers}{':status'};
		push @seen, ($update ? 'update ' : '') . $status;
		last if $status == 200;
	}

	return join ', ', @seen;
}

sub backend {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $hints = 0;
		while (<$client>) {
			$hints = $1 if m!^GET /(\d)!;
			last if /^\x0d?\x0a?$/;
		}

		for (1 .. $hints) {
			print $client "HTTP/1.1 103 Early Hints\x0d\x0a"
				. "Link: </a.css>; rel=preload\x0d\x0a\x0d\x0a";
			select undef, undef, undef, 0.1;
		}

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. "Content-Length: 0\x0d\x0aConnection: close\x0d\x0a\x0d\x0a";
		close $client;
	}
}
