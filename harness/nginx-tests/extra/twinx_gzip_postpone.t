#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: postpone_gzipping takes
# effect (#1017, piece 14). The backend sends 60000 pseudo-random letters,
# waits two seconds, then sends the last line and closes; nginx proxies it
# buffered and gzips it. With the default postpone_gzipping 0, zlib starts at
# once and the client has compressed blocks of the first part during the wait;
# with postpone_gzipping 64k, the 60000 bytes are kept uncompressed until the
# upstream ends, so the client has nothing during the wait, not even the
# header. The body after decoding is the same both times.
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
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Uncompress::Gunzip; };
plan(skip_all => "IO::Uncompress::Gunzip not found") if $@;

my $t = Test::Nginx->new()->has(qw/http proxy gzip/);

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

        gzip on;

        location /zero/ {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /held/ {
            postpone_gzipping 64k;
            proxy_pass http://127.0.0.1:8081/;
        }
    }
}

EOF

# the first part: 60000 pseudo-random letters, enough for zlib at the default
# level to write a few compressed blocks before the input ends

my ($x, $first) = (1, '');
for (1 .. 60000) {
	$x = ($x * 1103515245 + 12345) % 2**31;
	$first .= chr(97 + ($x >> 16) % 26);
}
my $last = "\nend\n";

$t->run_daemon(\&http_daemon, port(8081), $first, $last);
$t->plan(8)->run()->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

# each location: what the client has in the first second, while the upstream
# waits, and the whole answer

my ($early, $r) = get('/zero/t.html');
cmp_ok(length $early, '>', 5000, 'postpone_gzipping 0, compressed blocks sent during the wait');
check($r, 'postpone_gzipping 0');

($early, $r) = get('/held/t.html');
is(length $early, 0, 'postpone_gzipping 64k, nothing sent during the wait');
check($r, 'postpone_gzipping 64k');

###############################################################################

sub check {
	my ($r, $what) = @_;

	like($r, qr/^HTTP\/1\.1 200 /, "$what, status");
	like($r, qr/\x0d\x0aContent-Encoding: gzip\x0d\x0a/,
		"$what, Content-Encoding");

	my $body = http_content($r);
	$body = '' unless defined $body;
	my $plain = '';
	IO::Uncompress::Gunzip::gunzip(\$body => \$plain) if length $body;
	ok($plain eq $first . $last, "$what, body");
}

# sends the request, then returns the bytes read in the first second and the
# whole answer

sub get {
	my ($uri) = @_;

	my $s = http("GET $uri HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Accept-Encoding: gzip" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my $buf = '';
	my $end = time() + 1;
	while ((my $left = $end - time()) > 0) {
		last unless $sel->can_read($left);
		$s->sysread($buf, 65536, length $buf) or last;
	}
	my $early = $buf;

	while ($sel->can_read(5)) {
		$s->sysread($buf, 65536, length $buf) or last;
	}

	return ($early, $buf);
}

sub http_daemon {
	my ($port, $first, $last) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $request = 0;
		while (<$client>) {
			$request = 1;
			last if /^\x0d?\x0a?$/;
		}

		# waitforsocket() connects and closes without a request
		next unless $request;

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "Connection: close" . CRLF . CRLF
			. $first;
		select(undef, undef, undef, 2);
		print $client $last;
		close $client;
	}
}

###############################################################################
