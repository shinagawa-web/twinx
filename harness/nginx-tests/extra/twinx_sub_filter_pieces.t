#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Digest::MD5 qw/ md5_hex /;
use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy sub/);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        sub_filter needle REPLACED;

        location /proxy/ {
            sub_filter_once off;
            proxy_buffering on;
            proxy_buffer_size 4k;
            proxy_buffers 4 4k;
            proxy_busy_buffers_size 8k;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /once/ {
            alias %%TESTDIR%%/;
        }

        location /all/ {
            sub_filter_once off;
            alias %%TESTDIR%%/;
        }
    }
}

EOC

my $file = '.' x (2 * 1024 * 1024);
substr($file, $_ * 32768 - 3, 6) = 'needle' for 1 .. 63;
$t->write_file('t.html', $file);

my $first = 'needle' . 'x' x 99994;
my $last = "\nneedle end\n";

$t->run_daemon(\&http_daemon, port(8081), $first, $last);
$t->plan(8)->run()->waitforsocket('127.0.0.1:' . port(8081));

my ($head, $during, $rest) = get('/proxy/t.html');

like($during, qr/^[0-9a-f]+\x0d\x0aREPLACEDx/, 'upstream, first part replaced');
cmp_ok(length $during, '>', 50000, 'upstream, first part before the rest');
unlike($head, qr/Content-Length/i, 'upstream, no length');

(my $want = $first . $last) =~ s/needle/REPLACED/g;
is(md5_hex(unchunked($during . $rest)), md5_hex($want), 'upstream, body');

for my $loc ('once', 'all') {
	my $body = http_content(http_get("/$loc/t.html"));
	$body = '' unless defined $body;

	my $want = $file;
	if ($loc eq 'once') {
		$want =~ s/needle/REPLACED/;
	} else {
		$want =~ s/needle/REPLACED/g;
	}

	is(length $body, length $want, "file, $loc, length");
	is(md5_hex($body), md5_hex($want), "file, $loc, md5");
}

sub unchunked {
	my ($data) = @_;

	my $body = '';
	while ($data =~ /\G\x0d?\x0a?([0-9a-f]+)\x0d\x0a/gc) {
		my $n = hex $1 or last;
		$body .= substr($data, pos $data, $n);
		pos($data) += $n;
	}

	return $body;
}

sub get {
	my ($uri) = @_;

	my $s = http("GET $uri HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $deadline) = ('', time() + 0.6);
	while ((my $left = $deadline - time()) > 0) {
		last unless $sel->can_read($left);
		$s->sysread($buf, 65536, length $buf) or last;
	}

	my $rest = '';
	while ($sel->can_read(5)) {
		$s->sysread($rest, 65536, length $rest) or last;
	}

	my ($head, $during) = $buf =~ /^(.*?\x0d\x0a\x0d\x0a)(.*)$/s;
	($head, $during) = ('', '') unless defined $head;
	$rest =~ s/^.*?\x0d\x0a\x0d\x0a//s unless length $head;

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

		next unless $request;

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "Connection: close" . CRLF . CRLF
			. $first;
		select(undef, undef, undef, 1);
		print $client $last;
		close $client;
	}
}
