#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the http core directives
# that change how nginx reads the files it sends (directio,
# directio_alignment, open_file_cache_events, read_ahead) and how it sends
# them (send_lowat, request_pool_size). Each row of the tables below is one
# directive: a location, or for request_pool_size a server of its own, that
# sets it to a value other than its default, and requests to it. The same file
# runs on nginx and on twinx, and each response must be what nginx gives
# (status, the headers compared, body): a file is answered whole and a range
# of it as a 206, so the directive changes nothing a client sees.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

# each row: the directive, the location's own directives, and the files it is
# requested for; the location is /<n>/ for the row's index n, and every file
# is in each location's directory

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

my @rows = (
	# large.html is read with O_DIRECT, small.html is not
	'directio',
		'directio 4k;',
		[qw/ small.html large.html /],
	'directio_alignment',
		'directio 4k; directio_alignment 4k;',
		[qw/ small.html large.html /],
	'open_file_cache_events',
		'open_file_cache max=10; open_file_cache_events on;',
		[qw/ small.html large.html small.html large.html /],
	'read_ahead',
		'read_ahead 1m;',
		[qw/ small.html large.html /],
	# nginx on Linux warns that send_lowat is not supported and ignores it
	'send_lowat',
		'send_lowat 1k;',
		[qw/ small.html large.html /],
);

# request_pool_size is set in a server of its own

my @servers = (
	'request_pool_size', 'request_pool_size 1k;', 8081,
);

my ($locations, $servers, @cases, %index) = ('', '');
for (my $n = 0; $n < @rows / 3; $n++) {
	my ($name, $conf, $uris) = @rows[3 * $n .. 3 * $n + 2];
	$index{$name} = $n;
	$locations .= "        location /$n/ { $conf }\n";
	push @cases, [ $name, 8080, map { "/$n/$_" } @$uris ];
}
for (my $i = 0; $i < @servers / 3; $i++) {
	my ($name, $conf, $port) = @servers[3 * $i .. 3 * $i + 2];
	my $n = @cases;
	$index{$name} = $n;
	$servers .= "    server { listen 127.0.0.1:$port; root %%TESTDIR%%; $conf }\n";
	push @cases, [ $name, $port, map { "/$n/$_" } qw/ small.html large.html / ];
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }

$servers}

END

my $d = $t->testdir();

for my $n (0 .. $#cases) {
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

# ranges of large.html that do not start or end on a 4k boundary, asked of
# the rows that read it

my @ranges = ('1000-1999', '4095-8193', '139990-');
my $ranged = grep { grep { m!/large\.html$! } @$_[2 .. $#$_] } @cases;

# per request: status, Content-Type, Content-Length, ETag and body;
# per range: status, Content-Range and body

my $requests = 0;
$requests += @$_ - 2 for @cases;
$t->plan(5 * $requests + 3 * @ranges * $ranged);

$t->run();

###############################################################################

my (%passed, $total);

for my $case (@cases) {
	my ($name, $port, @uris) = @$case;
	my $ok = 1;
	for my $uri (@uris) {
		my ($file) = $uri =~ m!([^/]+)$!;
		my $r = http_get($uri, PeerAddr => '127.0.0.1:' . port($port));
		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		my $what = "$name, $uri";
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$what, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$what, Content-Type");
		$ok &= like($head, qr/\x0d\x0aContent-Length: \Q${\ length $files{$file}}\E\x0d\x0a/,
			"$what, Content-Length");
		$ok &= like($head, qr/\x0d\x0aETag: "[0-9a-f]+-[0-9a-f]+"\x0d\x0a/,
			"$what, ETag");
		$ok &= is($body, $files{$file}, "$what, body");
	}
	$passed{$name} = $ok;
}

# ranges of large.html are cut from the file at any offset

my $large = $files{'large.html'};
my $size = length $large;

for my $case (@cases) {
	my ($name, $port, @uris) = @$case;
	my ($uri) = grep { m!/large\.html$! } @uris or next;
	for my $range (@ranges) {
		my ($from, $to) = split /-/, $range, 2;
		$to = $size - 1 if $to eq '';
		my $r = http(<<EOF, PeerAddr => '127.0.0.1:' . port($port));
GET $uri HTTP/1.0
Host: localhost
Range: bytes=$range

EOF
		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		my $what = "$name, $uri, bytes=$range";
		$passed{$name} &= like($head, qr/^HTTP\/1\.1 206 Partial Content\x0d\x0a/,
			"$what, status");
		$passed{$name} &= like($head,
			qr/\x0d\x0aContent-Range: bytes $from-$to\/$size(\x0d\x0a|\z)/,
			"$what, Content-Range");
		$passed{$name} &= is($body, substr($large, $from, $to - $from + 1),
			"$what, body");
	}
}

$total = @cases;
diag("core files: " . (grep { $_ } values %passed) . " of $total");

###############################################################################
