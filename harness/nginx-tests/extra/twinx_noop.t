#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: options twinx accepts but
# does not carry out (no-ops). Each row of the table below is one such option:
# a location that sets it and requests to it. The same file runs on nginx and
# on twinx, and each response must be what nginx gives (status, the headers
# compared, body). Passing on nginx shows the expected values are right;
# passing on twinx shows the option changes nothing a client sees.
# docs/directives.md lists these no-ops with their reasons.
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

# each row: the option, the location's own directives, and the files it is
# requested for; the location is /<n>/ for the row's index n, and every file
# is in each location's directory

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

my @rows = (
	'access_log buffer= flush=',
		'access_log %%TESTDIR%%/buffered.log combined buffer=64k flush=1h;',
		[qw/ small.html large.html /],
	'postpone_output',
		'postpone_output 64k;',
		[qw/ small.html large.html /],
	'output_buffers',
		'sendfile off; output_buffers 1 1k;',
		[qw/ small.html large.html /],
);

my ($locations, @cases) = ('');
for (my $n = 0; $n < @rows / 3; $n++) {
	my ($name, $conf, $uris) = @rows[3 * $n .. 3 * $n + 2];
	$locations .= "        location /$n/ { $conf }\n";
	push @cases, [ $name, map { "/$n/$_" } @$uris ];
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
}

END

my $d = $t->testdir();

for my $n (0 .. $#cases) {
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

# per request: status, Content-Type, Content-Length, ETag and body
my $requests = 0;
$requests += @$_ - 1 for @cases;
$t->plan(5 * $requests + 1);

$t->run();

###############################################################################

my (%passed, $total);

for my $case (@cases) {
	my ($name, @uris) = @$case;
	my $ok = 1;
	for my $uri (@uris) {
		my ($file) = $uri =~ m!([^/]+)$!;
		my $r = http_get($uri);
		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$name, $uri, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$name, $uri, Content-Type");
		$ok &= like($head, qr/\x0d\x0aContent-Length: \Q${\ length $files{$file}}\E\x0d\x0a/,
			"$name, $uri, Content-Length");
		$ok &= like($head, qr/\x0d\x0aETag: "[0-9a-f]+-[0-9a-f]+"\x0d\x0a/,
			"$name, $uri, ETag");
		$ok &= is($body, $files{$file}, "$name, $uri, body");
	}
	$passed{$name} = $ok;
}

# buffer= and flush= change only when the lines are written: each request's
# line is in the log once the server has stopped

$t->stop();

my $log = $t->read_file('buffered.log');
my $name = $cases[0][0];
my $lines = grep { $log =~ /"GET \Q$_\E HTTP\/1\.0" 200 / } @{$cases[0]}[1 .. $#{$cases[0]}];
$passed{$name} &= is($lines, @{$cases[0]} - 1, "$name, lines logged");

$total = @cases;
diag("no-op: " . (grep { $_ } values %passed) . " of $total");

###############################################################################
