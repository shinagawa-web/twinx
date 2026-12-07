#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: reset_timedout_connection
# (#1017). With it on, nginx closes a connection it gives up on for a timeout
# with SO_LINGER 0, so the client gets an RST and its read fails with
# ECONNRESET; with it off the client reads the end of the stream (a FIN).
# `return 444` counts as a timeout here (ngx_http_finalize_request sets
# c->timedout for NGX_HTTP_CLOSE). Three cases, each with the directive on and
# off: `return 444`, a client that sends half of its body (client_body_timeout)
# and a client that does not read a large answer (send_timeout). The client
# reads until EOF or an error, and the test checks which one it got. Two more
# with it on: `return 408` is not a timeout (FIN), and the setting is the one
# of the location the request ends in, after `rewrite ... last` (RST).
# Checked against nginx 1.30.6.

###############################################################################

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

###############################################################################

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

# far more than the socket buffers of both ends hold, so that the send stalls
$t->write_file('big.bin', 'x' x (64 * 1024 * 1024));

$t->plan(8)->run();

###############################################################################

for my $how ('on', 'off') {
	my $want = $how eq 'on' ? 'reset' : 'eof';

	is(ended("GET /$how/444 HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. CRLF), $want, "return 444, $how");

	is(ended("POST /$how/body HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Content-Length: 10" . CRLF . CRLF . "12345"), $want,
		"client_body_timeout, $how");

	is(ended("GET /$how/big.bin HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Connection: close" . CRLF . CRLF, 3), $want,
		"send_timeout, $how");
}

is(ended("GET /on/408 HTTP/1.1" . CRLF . "Host: localhost" . CRLF . CRLF),
	'eof', 'return 408 is no timeout');
is(ended("GET /rewritten HTTP/1.1" . CRLF . "Host: localhost" . CRLF . CRLF),
	'reset', 'setting of the location after rewrite');

###############################################################################

# sends the request, waits the given seconds without reading, then reads until
# the end; returns "reset" for ECONNRESET, "eof" for the end of the stream,
# "error" for another error, and "none" if the connection is still open after
# ten seconds

sub ended {
	my ($request, $wait) = @_;

	my $s = http($request, start => 1);
	return 'error' unless $s;
	select(undef, undef, undef, $wait) if $wait;

	my $sel = IO::Select->new($s);
	my ($buf, $deadline) = ('', time() + 10);
	while ((my $left = $deadline - time()) > 0) {
		return 'none' unless $sel->can_read($left);
		my $n = $s->sysread($buf, 65536);
		return 'eof' if defined $n && $n == 0;
		next if defined $n;
		return $! == ECONNRESET ? 'reset' : 'error';
	}
	return 'none';
}

###############################################################################
