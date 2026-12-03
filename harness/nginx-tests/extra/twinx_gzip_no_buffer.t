#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: gzip_no_buffer of #760
# (group B of #724, plan #736). The backend sends 60000 pseudo-random letters,
# waits two seconds, then sends the last line and closes; nginx proxies it
# unbuffered and gzips it, once without gzip_no_buffer and once with
# gzip_no_buffer on. nginx answers the same both times: status, Content-Encoding,
# the compressed blocks of the first part sent during the wait, and the body
# after decoding (compared after decoding, since zlib's bytes may differ). With
# proxy_buffering off every buffer the upstream passes on is a flush, so gzip
# flushes after each read with or without gzip_no_buffer; a whole static file
# that fits in one read never reaches the code gzip_no_buffer changes. So twinx
# may take gzip_no_buffer as a no-op. On nginx, gzip_no_buffer can garble an
# answer that needs more than one gzip buffer (it passes on a gzip buffer that
# zlib still writes into); that is a bug twinx should not copy, so the gzip
# buffer here is 64k and the whole answer fits in it.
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
        gzip_buffers 4 64k;
        proxy_buffering off;

        location /off/ {
            proxy_pass http://127.0.0.1:8081/;
        }

        location /on/ {
            gzip_no_buffer on;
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

# each location: the client has the compressed blocks of the first part during
# the wait (more than 5000 bytes of body, chunk lines included)

for my $loc ('off', 'on') {
	my $what = $loc eq 'on' ? 'gzip_no_buffer on' : 'without gzip_no_buffer';
	my ($head, $during, $rest) = get("/$loc/t.html");

	like($head, qr/\x0d\x0aContent-Encoding: gzip\x0d\x0a/,
		"$what, Content-Encoding");
	cmp_ok(length $during, '>', 5000,
		"$what, compressed blocks sent during the wait");

	my $body = http_content($head . $during . $rest);
	$body = '' unless defined $body;
	my $plain = '';
	IO::Uncompress::Gunzip::gunzip(\$body => \$plain) if length $body;
	ok($plain eq $first . $last, "$what, body");

	like($head, qr/^HTTP\/1\.1 200 /, "$what, status");
}

###############################################################################

# sends the request, then returns the response header, the body bytes read in
# the second after the header, and the rest of the body

sub get {
	my ($uri) = @_;

	my $s = http("GET $uri HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Accept-Encoding: gzip" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $deadline) = ('', time() + 10);
	while ($buf !~ /\x0d\x0a\x0d\x0a/ && time() < $deadline) {
		last unless $sel->can_read(5);
		$s->sysread($buf, 65536, length $buf) or last;
	}

	my ($head, $during) = $buf =~ /^(.*?\x0d\x0a\x0d\x0a)(.*)$/s;
	return ($buf, '', '') unless defined $head;

	my $end = time() + 1;
	while ((my $left = $end - time()) > 0) {
		last unless $sel->can_read($left);
		$s->sysread($during, 65536, length $during) or last;
	}

	my $rest = '';
	while ($sel->can_read(5)) {
		$s->sysread($rest, 65536, length $rest) or last;
	}

	return ($head, $during, $rest);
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
