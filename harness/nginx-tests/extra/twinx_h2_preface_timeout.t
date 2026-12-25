#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 rewrite/)->plan(10);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        http2 on;
        client_header_timeout 1s;
        error_log %%TESTDIR%%/timeout.log info;

        location / {
            return 200 "SEE-THIS";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        http2 on;
        client_header_timeout 3s;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

EOF

$t->run();

my $start = "PRI * HTTP/2.0\r\n\r\n";

stalled($t, 1, 'start of the preface', $start);
stalled($t, 2, 'ten bytes', substr($start, 0, 10));
stalled($t, 3, 'start of the preface in two parts',
	substr($start, 0, 10), substr($start, 10));

my $s = Test::Nginx::HTTP2->new(port(8081), pure => 1, preface => $start);
select undef, undef, undef, 0.3;
$s->raw_write("SM\r\n\r\n");
$s->h2_settings(0);
my $sid = $s->new_stream();
my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
my ($data) = grep { $_->{type} eq 'DATA' } @$frames;
is($data && $data->{data}, 'SEE-THIS', 'rest of the preface after a pause');

sub stalled {
	my ($t, $number, $name, @parts) = @_;

	my $began = time();
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
	) or die "Can't connect to nginx: $!\n";
	$s->autoflush(1);

	while (@parts) {
		print $s shift @parts;
		select undef, undef, undef, 0.5 if @parts;
	}

	my $closed = IO::Select->new($s)->can_read(5);
	my $took = time() - $began;
	my $n = $closed ? sysread($s, my $buf, 1024) : -1;

	is($n, 0, "$name - closed with no answer");
	ok($took > 0.8 && $took < 3, "$name - closed at the timeout")
		or diag("closed after $took s");
	is(() = $t->read_file('timeout.log')
		=~ /client timed out .* while waiting for request/g,
		$number, "$name - logged");
}
