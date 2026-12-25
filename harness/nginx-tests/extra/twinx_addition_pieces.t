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

my $t = Test::Nginx->new()->has(qw/http proxy addition/);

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

        add_before_body /before;
        add_after_body /after;

        location /proxy/ {
            proxy_http_version 1.1;
            proxy_buffering on;
            proxy_buffer_size 4k;
            proxy_buffers 4 4k;
            proxy_busy_buffers_size 8k;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /file/ {
            alias %%TESTDIR%%/;
        }

        location /before {
            return 200 "BEFORE\n";
        }

        location /after {
            return 200 "AFTER\n";
        }
    }
}

EOC

my $file = join '', map { sprintf "%07d\n", $_ } 1 .. 262144;
$t->write_file('t.html', $file);

my $first = 'x' x 100000;
my $last = "\nend\n";

$t->run_daemon(\&http_daemon, port(8081), $first, $last);
$t->plan(14)->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $uri ('/proxy/length.html', '/proxy/chunked.html', '/proxy/close.html') {
	my ($head, $during, $rest) = get($uri);

	like($during, qr/^7\x0d\x0aBEFORE\n\x0d\x0a[0-9a-f]+\x0d\x0ax/,
		"$uri, text before and first part");
	cmp_ok(length $during, '>', 50000, "$uri, first part before the rest");
	unlike($head, qr/Content-Length/i, "$uri, no length");
	is(md5_hex(unchunked($during . $rest)),
		md5_hex("BEFORE\n$first${last}AFTER\n"), "$uri, body");
}

my $body = http_content(http_get('/file/t.html'));
$body = '' unless defined $body;

is(length $body, length($file) + 13, 'file, length');
is(md5_hex($body), md5_hex("BEFORE\n${file}AFTER\n"), 'file, md5');

sub unchunked {
	my ($data) = @_;

	my $body = '';
	while ($data =~ /\G\x0d?\x0a?([0-9a-f]+)\x0d\x0a/gc) {
		my $n = hex $1 or last;
		my $at = pos $data;
		$body .= substr($data, $at, $n);
		pos($data) = $at + $n;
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

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		next unless $uri;

		my $chunked = $uri =~ /chunked/;
		my $part = sub {
			my ($data) = @_;
			return $data unless $chunked;
			return sprintf('%x', length $data) . CRLF . $data . CRLF;
		};

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. ($chunked ? "Transfer-Encoding: chunked" . CRLF : '')
			. ($uri =~ /length/ ? "Content-Length: "
				. length($first . $last) . CRLF : '')
			. "Connection: close" . CRLF . CRLF
			. $part->($first);
		select(undef, undef, undef, 1);
		print $client $part->($last) . ($chunked ? '0' . CRLF . CRLF : '');
		close $client;
	}
}
