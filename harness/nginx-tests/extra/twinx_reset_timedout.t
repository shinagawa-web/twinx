#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Errno qw/ ECONNRESET /;
use IO::Select;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/);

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

        client_body_timeout 1s;
        send_timeout 1s;

        location /on/ {
            alias %%TESTDIR%%/;
            reset_timedout_connection on;

            location = /on/444 {
                return 444;
            }

            location = /on/body {
                proxy_pass http://127.0.0.1:8081/;
            }

            location = /on/408 {
                return 408;
            }
        }

        location = /rewritten {
            rewrite ^ /final last;
        }

        location = /final {
            reset_timedout_connection on;
            return 444;
        }

        location /off/ {
            alias %%TESTDIR%%/;
            reset_timedout_connection off;

            location = /off/444 {
                return 444;
            }

            location = /off/body {
                proxy_pass http://127.0.0.1:8081/;
            }
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "body\n";
        }
    }
}

EOF

my $size = 64 * 1024 * 1024;
$t->write_file('big.bin', 'x' x $size);

$t->plan(9)->run();

for my $how ('on', 'off') {
	my $want = $how eq 'on' ? 'reset' : 'eof';

	is(ended("GET /$how/444 HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. CRLF), $want, "return 444, $how");

	is(ended("POST /$how/body HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Content-Length: 10" . CRLF . CRLF . "12345"), $want,
		"client_body_timeout, $how");

	is(ended("GET /$how/big.bin HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Connection: close" . CRLF . CRLF, 3, \my $got), $want,
		"send_timeout, $how");

	ok($got > 0 && $got < $size, "send_timeout cuts the answer, $how")
		or diag("$got bytes") if $how eq 'off';
}

is(ended("GET /on/408 HTTP/1.1" . CRLF . "Host: localhost" . CRLF . CRLF),
	'eof', 'return 408 is no timeout');
is(ended("GET /rewritten HTTP/1.1" . CRLF . "Host: localhost" . CRLF . CRLF),
	'reset', 'setting of the location after rewrite');

sub ended {
	my ($request, $wait, $got) = @_;

	my $s = http($request, start => 1);
	return 'error' unless $s;
	select(undef, undef, undef, $wait) if $wait;

	my $sel = IO::Select->new($s);
	my ($buf, $deadline) = ('', time() + 10);
	while ((my $left = $deadline - time()) > 0) {
		return 'none' unless $sel->can_read($left);
		my $n = $s->sysread($buf, 65536);
		return 'eof' if defined $n && $n == 0;
		$$got += $n if defined $n;
		next if defined $n;
		return $! == ECONNRESET ? 'reset' : 'error';
	}
	return 'none';
}
