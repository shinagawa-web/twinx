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

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc/)->plan(4);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 http2;
        server_name  localhost;

        client_max_body_size 4m;

        location / {
            grpc_pass 127.0.0.1:8081;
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

my $size = 2 * 1024 * 1024;

my $s = Test::Nginx::HTTP2->new();
my $sid = $s->new_stream({ body_more => 1, headers => [
	{ name => ':method', value => 'POST', mode => 0 },
	{ name => ':scheme', value => 'http', mode => 0 },
	{ name => ':path', value => '/', mode => 0 },
	{ name => ':authority', value => 'localhost', mode => 1 },
	{ name => 'content-length', value => $size, mode => 1 }]});

my ($c, $up) = backend($server);
my $sent = 0;
my %got = (length => 0, fin => 0);

transfer($s, $sid, $c, \$sent, \%got, $size, 2);

is($got{length}, 65535, 'upstream window filled');
cmp_ok($sent, '<', 512 * 1024, 'client stopped');

$c->h2_window(2 * $size);
$c->h2_window(2 * $size, $up);

transfer($s, $sid, $c, \$sent, \%got, $size, 5);

is($got{length}, $size, 'whole body');

$c->new_stream({ headers => [
	{ name => ':status', value => '200', mode => 0 },
	{ name => 'content-type', value => 'application/grpc', mode => 2 },
	{ name => 'grpc-status', value => '0', mode => 2 },
]}, $up);

my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
is($frame->{headers}{':status'}, 200, 'answer');

sub backend {
	my ($server) = @_;

	IO::Select->new($server)->can_read(5) or die "no connection\n";
	my $client = $server->accept() or die "no connection\n";
	$client->sysread(my $buf, 24) == 24 or die "no preface\n";

	my $c = Test::Nginx::HTTP2->new(1, socket => $client,
		pure => 1, preface => '');
	my $frames = $c->read(all => [{ type => 'HEADERS' }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;

	$c->h2_settings(0);
	$c->h2_settings(1);

	return ($c, $frame->{sid});
}

sub transfer {
	my ($s, $sid, $c, $sent, $got, $size, $idle) = @_;
	my $last = time();

	while (!$got->{fin} && time() - $last <= $idle) {
		$s->read(all => [{ type => 'NONE' }], wait => 0.02);

		while ($$sent < $size) {
			my ($n) = sort { $a <=> $b } 16384, $s->{conn_window},
				$s->{streams}{$sid}, $size - $$sent;
			last if $n <= 0;

			my $fin = $$sent + $n == $size ? 1 : 0;
			$s->raw_write(pack('NCNa*', $n << 8, $fin, $sid, 'x' x $n));
			$$sent += $n;
			$s->{conn_window} -= $n;
			$s->{streams}{$sid} -= $n;
			$last = time();
		}

		for my $f (@{$c->read(all => [{ type => 'NONE' }], wait => 0.02)}) {
			next unless $f->{type} eq 'DATA';
			$got->{length} += $f->{length};
			$got->{fin} = 1 if $f->{flags} & 1;
			$last = time();
		}
	}
}
