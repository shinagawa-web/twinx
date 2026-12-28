#!/usr/bin/perl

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

        location /buffering/ {
            proxy_buffering on;
            proxy_pass http://127.0.0.1:8081/;

            location /buffering/on/ {
                gzip_no_buffer on;
                proxy_pass http://127.0.0.1:8081/;
            }
        }
    }
}

EOF

my ($x, $first) = (1, '');
for (1 .. 60000) {
	$x = ($x * 1103515245 + 12345) % 2**31;
	$first .= chr(97 + ($x >> 16) % 26);
}
my $last = "\nend\n";

$t->run_daemon(\&http_daemon, port(8081), $first, $last,
	$t->testdir());
$t->plan(11)->run()->waitforsocket('127.0.0.1:' . port(8081));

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

my $without = request('/buffering/held');
ok($t->waitforfile($t->testdir() . '/sent'), 'proxy_buffering on, part sent');

my $with = request('/buffering/on/held');
cmp_ok(length early($with, 5000, 10), '>', 5000,
	'proxy_buffering on, gzip_no_buffer on, compressed blocks sent early');
is(length early($without, 0, 0), 0,
	'proxy_buffering on, without gzip_no_buffer, nothing sent early');

sub request {
	my ($uri) = @_;

	return http("GET $uri HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Accept-Encoding: gzip" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
}

sub early {
	my ($s, $enough, $wait) = @_;

	my $sel = IO::Select->new($s);
	my ($buf, $body, $deadline) = ('', '', time() + $wait);
	while (length $body <= $enough) {
		my $left = $deadline - time();
		last unless $sel->can_read($left > 0 ? $left : 0);
		$s->sysread($buf, 65536, length $buf) or last;
		($body) = $buf =~ /\x0d\x0a\x0d\x0a(.*)$/s;
		$body = '' unless defined $body;
	}
	return $body;
}

sub get {
	my ($uri) = @_;

	my $s = request($uri);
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
	my ($port, $first, $last, $dir) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my @held;

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $request = '';
		while (<$client>) {
			$request ||= $_;
			last if /^\x0d?\x0a?$/;
		}

		next unless $request;

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "Connection: close" . CRLF . CRLF
			. $first;

		if ($request =~ /held/) {
			push @held, $client;
			open my $fh, '>', "$dir/sent" or die "Can't create sent: $!\n";
			close $fh;
			next;
		}

		select(undef, undef, undef, 2);
		print $client $last;
		close $client;
	}
}
