#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: HTTP/1 client_header_timeout
# and client_body_timeout (#1059). nginx-tests has no test that lets either of
# them run out.
# Written in nginx-tests' style and checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/)->plan(4)
	->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format status $status;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        client_header_timeout 1s;
        client_body_timeout 1s;

        access_log %%TESTDIR%%/status.log status;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log off;

        location / {
            return 200 "ok";
        }
    }
}

END

$t->run();

###############################################################################

# What the server sends after the client stalls, up to the close; undef if
# the connection is still open after 5 seconds.

sub stalled {
	my ($sent) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080),
	) or die "Can't connect to nginx: $!\n";
	$s->autoflush(1);
	print $s $sent;

	my $got = '';
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(5);
		while (1) {
			my $n = $s->sysread(my $buf, 4096);
			last unless $n;
			$got .= $buf;
		}
		alarm(0);
	};
	alarm(0);
	return if $@;
	return $got;
}

is(stalled("GET / HT"), '', 'request line stalled: closed, no answer');

is(stalled("GET / HTTP/1.1\r\nHost: lo"), '',
	'headers stalled: closed, no answer');

is(stalled("POST / HTTP/1.1\r\nHost: localhost\r\n"
	. "Content-Length: 10\r\n\r\n12345"), '',
	'body stalled: closed, no answer');

$t->stop();

is($t->read_file('status.log'), "408\n408\n408\n", '408 in the access log');

###############################################################################
