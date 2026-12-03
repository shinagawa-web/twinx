#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the grpc connection and
# header options of #753 (group B of #724, plan #736). Each row of the table
# below is one directive, set in a location of its own that passes to a gRPC
# backend, or a location with the defaults to compare with. The backend is
# this script, speaking HTTP/2 with Test::Nginx::HTTP2 as nginx-tests' grpc.t
# does; it answers with the headers the row gives and an X-Peer header naming
# the address the connection came from. The same file runs on nginx and on
# twinx, and each response must be what nginx gives: status, the header
# compared and the body.
# grpc_socket_keepalive changes nothing a client sees, so its row shows the
# answer is the same as with the defaults.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc/);

# each row: the directive, what its location sets besides grpc_pass, the
# headers the backend adds to its answer, the header compared and its value
# (undef: not in the answer), and the body; the location is /<n>/ for the
# row's index n

my @rows = (
	[ 'grpc_hide_header (defaults)', '',
		[ 'x-secret' => 's' ], 'X-Secret', 's', 'Hello world' ],
	[ 'grpc_hide_header', 'grpc_hide_header X-Secret;',
		[ 'x-secret' => 's' ], 'X-Secret', undef, 'Hello world' ],
	[ 'grpc_pass_header (defaults)', '',
		[ 'x-accel-buffering' => 'no' ], 'X-Accel-Buffering', undef,
		'Hello world' ],
	[ 'grpc_pass_header', 'grpc_pass_header X-Accel-Buffering;',
		[ 'x-accel-buffering' => 'no' ], 'X-Accel-Buffering', 'no',
		'Hello world' ],
	[ 'grpc_ignore_headers (defaults)', '',
		[ 'x-accel-redirect' => '/r/' ], 'X-Accel-Redirect', undef,
		'redirected' ],
	[ 'grpc_ignore_headers', 'grpc_ignore_headers X-Accel-Redirect;',
		[ 'x-accel-redirect' => '/r/' ], 'X-Accel-Redirect', undef,
		'Hello world' ],
	[ 'grpc_bind (defaults)', '',
		[], 'X-Peer', '127.0.0.1', 'Hello world' ],
	[ 'grpc_bind', 'grpc_bind 127.0.0.2;',
		[], 'X-Peer', '127.0.0.2', 'Hello world' ],
	[ 'grpc_socket_keepalive', 'grpc_socket_keepalive on;',
		[], 'X-Peer', '127.0.0.1', 'Hello world' ],
);

my $locations = '';
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ {\n"
		. "            grpc_pass 127.0.0.1:8081;\n"
		. ($rows[$n][1] ? "            $rows[$n][1]\n" : '')
		. "        }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /r/ {
            return 200 "redirected";
        }

$locations    }
}

END

$t->run()->plan(3 * @rows);

###############################################################################

my $server = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalHost => '127.0.0.1',
	LocalPort => port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

for my $n (0 .. $#rows) {
	my ($name, undef, $extra, $header, $value, $body) = @{$rows[$n]};

	my $s = http_get("/$n/", start => 1);
	backend($extra);
	my $r = http_end($s);

	like($r, qr!^HTTP/1\.1 200 !, "$name status");
	my ($got) = $r =~ /^\Q$header\E: (.*?)\x0d$/mi;
	is($got, $value, "$name $header");
	my ($content) = ($r // '') =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	is($content, $body, "$name body");
}

###############################################################################

# accept one connection from the server, read its request, and answer it with
# the given headers, X-Peer and "Hello world"

sub backend {
	my ($extra) = @_;

	IO::Select->new($server)->can_read(5) or return;
	my $client = $server->accept() or return;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(5);

		$client->sysread(my $buf, 24) == 24 or die "no preface\n";

		my $c = Test::Nginx::HTTP2->new(1, socket => $client,
			pure => 1, preface => "") or die "no h2\n";
		my $frames = $c->read(all => [{ fin => 4 }]);
		my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
		my $sid = $frame->{sid};

		$c->h2_settings(0);
		$c->h2_settings(1);

		my @h = (
			{ name => ':status', value => '200', mode => 0 },
			{ name => 'content-type', value => 'application/grpc',
				mode => 2 },
			{ name => 'x-peer', value => $client->peerhost(),
				mode => 2 },
		);
		my @e = @$extra;
		while (my ($k, $v) = splice(@e, 0, 2)) {
			push @h, { name => $k, value => $v, mode => 2 };
		}

		$c->new_stream({ body_more => 1, headers => \@h }, $sid);
		$c->h2_body('Hello world', { body_more => 1 });
		$c->new_stream({ headers => [
			{ name => 'grpc-status', value => '0', mode => 2 },
		]}, $sid);

		# wait until the server is done with the connection
		1 while $client->sysread($buf, 4096);

		alarm(0);
	};
	alarm(0);

	close $client;
}

###############################################################################
