#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: postpone_output (#1017).
# nginx's write filter holds output back while less than postpone_output
# bytes (1460 by default) are pending and no buffer flushes or ends the
# answer. The head of a proxied answer is sent without a flush, so by
# default it waits; postpone_output 0 sends it at once. With proxy_buffering
# on, the event pipe passes a body buffer on only when it is full or holds
# the rest of a known length, so a first short piece waits for the rest
# whatever postpone_output says. An unbuffered proxied answer flushes each
# piece, so postpone_output does not hold it back. The upstream here sends
# its head and 100 bytes, waits 2 seconds, then sends the rest.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/)->plan(6)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /default {
            proxy_pass http://127.0.0.1:8081;
        }

        location /zero {
            proxy_pass http://127.0.0.1:8081;
            postpone_output 0;
        }

        location /unbuffered {
            proxy_pass http://127.0.0.1:8081;
            proxy_buffering off;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

my $first = 'x' x 100;
my $rest = 'y' x 100;

my ($early, $all) = early('/default');
is($early, '', 'default: nothing during the pause');
like($all, qr/\x0d\x0a\x0d\x0a$first$rest$/, 'default: whole answer');

($early, $all) = early('/zero');
like($early, qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0a$/s, 'postpone_output 0: head alone at once');
like($all, qr/\x0d\x0a\x0d\x0a$first$rest$/, 'postpone_output 0: whole answer');

($early, $all) = early('/unbuffered');
like($early, qr/\x0d\x0a\x0d\x0a$first$/, 'unbuffered: first piece at once');
like($all, qr/\x0d\x0a\x0d\x0a$first$rest$/, 'unbuffered: whole answer');

###############################################################################

# what the client gets in the first second, and then all of the answer

sub early {
	my ($uri) = @_;

	my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080))
		or die "Can't connect to nginx: $!\n";
	print $s "GET $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a";

	my ($got, $sel) = ('', IO::Select->new($s));
	my $until = time() + 1;

	while ((my $left = $until - time()) > 0) {
		last unless $sel->can_read($left);
		my $n = $s->sysread(my $buf, 4096);
		last unless $n;
		$got .= $buf;
	}

	my $early = $got;

	while ($sel->can_read(5)) {
		my $n = $s->sysread(my $buf, 4096);
		last unless $n;
		$got .= $buf;
	}

	return ($early, $got);
}

###############################################################################

sub http_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		while (<$client>) {
			last if (/^\x0d?\x0a?$/);
		}

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. "Content-Length: 200\x0d\x0a"
			. "Connection: close\x0d\x0a\x0d\x0a"
			. ('x' x 100);

		select undef, undef, undef, 2;

		print $client 'y' x 100;
		close $client;
	}
}

###############################################################################
