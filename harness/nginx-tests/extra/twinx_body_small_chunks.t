#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ IPPROTO_TCP TCP_NODELAY /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(6);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        client_body_buffer_size 1k;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location = /second {
            return 200 "second answer";
        }
    }
}

END

$t->run_daemon(\&backend, port(8081));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

foreach my $case ([100, 1, 'below the buffer'], [1500, 1, 'above the buffer'],
	[700, 7, 'above the buffer, pieces across chunks'])
{
	my ($n, $size, $name) = @$case;
	my $body = join '', map { chr(97 + $_ % 26) } 1 .. $n;
	my $raw = join '', map { "1\r\n$_\r\n" } split //, $body;
	my $got = send_pieces($raw . "0\r\n\r\n", $size == 1 ? 6 : $size);

	like($got, qr/\r\n\r\nbody=\Q$body\E;/, "body $name");
	like($got, qr/second answer$/, "second request $name");
}

sub send_pieces {
	my ($raw, $size) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	) or return '';
	$s->setsockopt(IPPROTO_TCP, TCP_NODELAY, 1);
	local $SIG{PIPE} = 'IGNORE';

	$s->syswrite("POST / HTTP/1.1\r\nHost: localhost\r\n"
		. "Transfer-Encoding: chunked\r\n\r\n");
	foreach my $piece (unpack "(a$size)*", $raw) {
		$s->syswrite($piece);
		select undef, undef, undef, 0.0002;
	}
	$s->syswrite("GET /second HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n");

	my $got = '';
	while (IO::Select->new($s)->can_read(8)) {
		$s->sysread($got, 65536, length $got) or last;
	}
	return $got;
}

sub backend {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	) or die "Can't create listening socket: $!\n";
	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $length = 0;
		while (my $line = <$client>) {
			$length = $1 if $line =~ /^content-length: (\d+)/i;
			last if $line eq "\r\n";
		}
		my $body = '';
		read $client, $body, $length;
		my $answer = "body=$body;";
		print $client "HTTP/1.0 200 OK\r\nContent-Length: "
			. length($answer) . "\r\n\r\n$answer";
		close $client;
	}
}
