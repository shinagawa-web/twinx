#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/);

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

my @rows = (
	'proxy_cache_path use_temp_path=on',
		'proxy_pass http://127.0.0.1:8081; proxy_cache ON;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
	'proxy_cache_path loader_*, manager_*',
		'proxy_pass http://127.0.0.1:8081; proxy_cache PACE;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
);

my ($locations, @cases, %index) = ('');
for (my $n = 0; $n < @rows / 3; $n++) {
	my ($name, $conf, $uris) = @rows[3 * $n .. 3 * $n + 2];
	$index{$name} = $n;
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

    proxy_cache_path %%TESTDIR%%/cache_on keys_zone=ON:1m use_temp_path=on;
    proxy_cache_path %%TESTDIR%%/cache_pace keys_zone=PACE:1m
                     loader_files=10 loader_sleep=10ms loader_threshold=20ms
                     manager_files=10 manager_sleep=10ms manager_threshold=20ms;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        root %%TESTDIR%%;
    }
}

END

my $d = $t->testdir();

for my $n (0 .. $#cases) {
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

my $requests = 0;
$requests += @$_ - 1 for @cases;
$t->plan(5 * $requests + 2);

$t->run();

my (%passed, $total);

for my $case (@cases) {
	my ($name, @uris) = @$case;
	my $ok = 1;
	for my $uri (@uris) {
		my ($file) = $uri =~ m!([^/]+)$!;
		my $r = http_get($uri);
		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		my $what = join ', ', $name, $uri;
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

for my $name ('proxy_cache_path use_temp_path=on',
	'proxy_cache_path loader_*, manager_*')
{
	my $uri = "/$index{$name}/small.html";
	$passed{$name} &= like(http_get($uri),
		qr/\x0d\x0aX-Cache: HIT\x0d\x0a(.*\x0d\x0a)?\x0d\x0asmall\z/s, "$name, $uri, HIT");
}

$total = @cases;
diag("no-op: " . (grep { $_ } values %passed) . " of $total");
