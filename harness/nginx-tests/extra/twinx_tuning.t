#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the tuning directives of
# #652 (task 2.2 of #651), common in real configurations, each carried out or
# accepted as a no-op. Each row of the table below is one directive: what it
# sets, in main, events, http or a location of its own, and requests to that
# location. The same file runs on nginx and on twinx, and each response must be
# what nginx gives (status, the headers compared, body; a gzipped body after
# decoding, since zlib's bytes may differ). Passing on nginx shows the
# expected values are right; passing on twinx shows twinx answers the same.
# docs/directives.md lists the no-ops with their reasons.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT :gzip http_content /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Uncompress::Gunzip; };
plan(skip_all => "IO::Uncompress::Gunzip not found") if $@;

my $t = Test::Nginx->new()->has(qw/http gzip/);

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

# each row: the directive, where it is set (main, events, http or location),
# what is set there, and whether its location gzips; the location is /<n>/
# for the row's index n, and every file is in each location's directory and
# requested from it with and without Accept-Encoding: gzip; #652 lists 30
# directives, and "tuning: N of N" below counts the rows done so far
#
# to add a row, add it here; a directive of main, events or http goes in the
# block of that name, so the rows of one block must agree with each other

my @rows = (
	'multi_accept', 'events', 'multi_accept on;', 0,
	'use', 'events', 'use epoll;', 0,
	'accept_mutex', 'events', 'accept_mutex on;', 0,
	'worker_cpu_affinity', 'main', 'worker_cpu_affinity auto;', 0,
	'gzip_comp_level', 'location', 'gzip_comp_level 9;', 1,
	'gzip_buffers', 'location', 'gzip_buffers 16 8k;', 1,
	'reset_timedout_connection', 'location', 'reset_timedout_connection on;', 0,
	'aio', 'location', 'aio threads;', 0,
	'aio_write', 'location', 'aio_write on;', 0,
);

my %block = (main => '', events => '', http => '');
my ($locations, @cases) = ('');
for (my $n = 0; $n < @rows / 4; $n++) {
	my ($name, $where, $conf, $gzip) = @rows[4 * $n .. 4 * $n + 3];
	my $own = $where eq 'location' ? "$conf " : '';
	$block{$where} .= "    $conf\n" unless $where eq 'location';
	$own .= 'gzip on; gzip_vary on;' if $gzip;
	$locations .= "        location /$n/ { $own }\n";
	push @cases, [ $name, $n, $gzip ];
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

$block{main}
events {
$block{events}}

http {
    %%TEST_GLOBALS_HTTP%%

$block{http}
    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }
}

END

my $d = $t->testdir();

for my $case (@cases) {
	my $n = $case->[1];
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

# per file: plain (status, Content-Type, Content-Length, ETag, body) and with
# Accept-Encoding: gzip (status, Content-Type, Content-Encoding, Vary, body)
$t->plan(@cases * keys(%files) * 10);

$t->run();

###############################################################################

my %passed;

for my $case (@cases) {
	my ($name, $n, $gzip) = @$case;
	my $ok = 1;
	for my $file (sort keys %files) {
		my $uri = "/$n/$file";
		my $size = length $files{$file};

		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, http_get($uri), 2;
		$head = ($head // '') . "\x0d\x0a";
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$name, $uri, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$name, $uri, Content-Type");
		$ok &= like($head, qr/\x0d\x0aContent-Length: $size\x0d\x0a/,
			"$name, $uri, Content-Length");
		$ok &= like($head, qr/\x0d\x0aETag: "[0-9a-f]+-[0-9a-f]+"\x0d\x0a/,
			"$name, $uri, ETag");
		$ok &= is($body, $files{$file}, "$name, $uri, body");

		my $r = http_gzip_request($uri) // '';
		($head) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head = ($head // '') . "\x0d\x0a";
		$body = http_content($r);
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$name, $uri, gzip, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$name, $uri, gzip, Content-Type");
		# gzip_min_length is 20 by default
		if ($gzip && $size >= 20) {
			$ok &= like($head, qr/\x0d\x0aContent-Encoding: gzip\x0d\x0a/,
				"$name, $uri, gzip, Content-Encoding");
			$ok &= like($head, qr/\x0d\x0aVary: Accept-Encoding\x0d\x0a/,
				"$name, $uri, gzip, Vary");
			my $plain;
			IO::Uncompress::Gunzip::gunzip(\$body => \$plain);
			$body = $plain;
		} else {
			$ok &= unlike($head, qr/\x0d\x0aContent-Encoding:/i,
				"$name, $uri, gzip, no Content-Encoding");
			$ok &= unlike($head, qr/\x0d\x0aVary:/i, "$name, $uri, gzip, no Vary");
		}
		$ok &= is($body, $files{$file}, "$name, $uri, gzip, body");
	}
	$passed{$name} = $ok;
}

diag("$_: " . ($passed{$_} ? 'done' : 'not done')) for map { $_->[0] } @cases;
diag("tuning: " . (grep { $_ } values %passed) . " of " . @cases);

###############################################################################
