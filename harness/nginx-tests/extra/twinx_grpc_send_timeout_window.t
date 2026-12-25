#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Time::HiRes qw/time/;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc/)->plan(8);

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
        grpc_send_timeout 1s;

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

my $part = 128 * 1024;

my ($s, $sid, $c, $up) = request($server, 1024 * 1024);
my $start = time();
transfer($s, $sid, $c, $part, 0, 0.3);
is(status($s, $sid, 5), 504, 'no window');
my $took = time() - $start;
cmp_ok($took, '>', 0.9, 'not before the timeout');
cmp_ok($took, '<', 3, 'soon after the timeout');
like($t->read_file('error.log'),
	qr/upstream timed out .*while sending request to upstream/, 'logged');

($s, $sid, $c, $up) = request($server, $part);
my $got = transfer($s, $sid, $c, $part, 1, 0.5);

for (1 .. 4) {
	$c->h2_window(8192);
	$c->h2_window(8192, $up);
	$got += transfer($s, $sid, $c, 0, 0, 0.5);
}

$c->h2_window($part);
$c->h2_window($part, $up);
$got += transfer($s, $sid, $c, 0, 0, 0.5);
is($got, $part, 'window in parts, whole body');
answer($c, $up);
is(status($s, $sid, 5), 200, 'window in parts');

($s, $sid, $c, $up) = request($server, 2000);
$got = transfer($s, $sid, $c, 1000, 0, 2);
$got += transfer($s, $sid, $c, 1000, 1, 0.5);
is($got, 2000, 'slow client, whole body');
answer($c, $up);
is(status($s, $sid, 5), 200, 'slow client');

sub request {
	my ($server, $size) = @_;

	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ body_more => 1, headers => [
		{ name => ':method', value => 'POST', mode => 0 },
		{ name => ':scheme', value => 'http', mode => 0 },
		{ name => ':path', value => '/', mode => 0 },
		{ name => ':authority', value => 'localhost', mode => 1 },
		{ name => 'content-length', value => $size, mode => 1 }]});

	IO::Select->new($server)->can_read(5) or die "no connection\n";
	my $client = $server->accept() or die "no connection\n";
	$client->sysread(my $buf, 24) == 24 or die "no preface\n";

	my $c = Test::Nginx::HTTP2->new(1, socket => $client,
		pure => 1, preface => '');
	my $frames = $c->read(all => [{ type => 'HEADERS' }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;

	$c->h2_settings(0);
	$c->h2_settings(1);

	return ($s, $sid, $c, $frame->{sid});
}

sub transfer {
	my ($s, $sid, $c, $size, $last, $time) = @_;
	my ($end, $got) = (time() + $time, 0);
	$s->{unsent} = { size => $size, last => $last } if $size;
	my $left = $s->{unsent};

	while (time() < $end) {
		$s->read(all => [{ type => 'NONE' }], wait => 0.02);

		while ($left->{size}) {
			my ($n) = sort { $a <=> $b } 16384, $s->{conn_window},
				$s->{streams}{$sid}, $left->{size};
			last if $n <= 0;

			$left->{size} -= $n;
			my $fin = $left->{last} && !$left->{size} ? 1 : 0;
			$s->raw_write(pack('NCNa*', $n << 8, $fin, $sid, 'x' x $n));
			$s->{conn_window} -= $n;
			$s->{streams}{$sid} -= $n;
		}

		my $frames = $c->read(all => [{ type => 'NONE' }], wait => 0.02);
		$got += $_->{length} for grep { $_->{type} eq 'DATA' } @$frames;
	}

	return $got;
}

sub answer {
	my ($c, $sid) = @_;

	$c->new_stream({ headers => [
		{ name => ':status', value => '200', mode => 0 },
		{ name => 'content-type', value => 'application/grpc', mode => 2 },
		{ name => 'grpc-status', value => '0', mode => 2 },
	]}, $sid);
}

sub status {
	my ($s, $sid, $wait) = @_;

	my $frames = $s->read(all => [{ sid => $sid, type => 'HEADERS' }],
		wait => $wait);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}{':status'};
}
