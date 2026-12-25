#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy cache limit_req limit_conn upstream_zone/);

my $up = "upstream u {\nserver 127.0.0.1:8081;\nzone X 1m;\n}";
my $ssl = 'ssl_session_cache shared:X:1m;';
my $server = "server {\nlisten 127.0.0.1:8080;\n$ssl\n}";
my $req = 'limit_req_zone $uri zone=X:1m rate=1r/s;';
my $conn = 'limit_conn_zone $uri zone=X:2m;';
my $cache = 'proxy_cache_path c keys_zone=X:1m;';
my $ocsp = 'ssl_ocsp_cache shared:X:1m;';

my @refused = (
	'upstream, session cache' => [$up, $ssl], 1,
	'session cache, upstream' => [$ssl, $up], 3,
	'upstream, limit_req_zone' => [$up, $req], 1,
	'limit_req_zone, upstream' => [$req, $up], 3,
	'upstream, limit_conn_zone' => [$up, $conn], 1,
	'upstream, cache path' => [$up, $cache], 1,
	'cache path, upstream' => [$cache, $up], 3,
	'session cache, limit_req_zone' => [$ssl, $req], 1,
	'limit_conn_zone, session cache' => [$conn, $ssl], 1,
	'session cache, cache path' => [$ssl, $cache], 1,
	'cache path, session cache of a server' => [$cache, $server], 3,
	'session cache of a server, limit_req_zone' => [$server, $req], 1,
	'session cache, OCSP cache' => [$ssl, $ocsp], 1,
);

my $size = "upstream v {\nserver 127.0.0.1:8081;\nzone X 2m;\n}";

$t->plan(@refused / 3 + 3);
$t->write_file('error.log', '');

while (my ($name, $parts, $line) = splice @refused, 0, 3) {
	my $at = 2 + ($parts->[0] =~ tr/\n//) + 1 + $line;
	like(checked($t, @$parts), qr/\[emerg\] (?:\d+#\d+: )?the shared memory zone "X" is already declared for a different use in \S+test\.conf:$at$/m, $name);
}

like(checked($t, $up, $size), qr/the size 2097152 of shared memory zone "X" conflicts with already declared size 1048576 in /, 'two sizes in upstreams');
like(checked($t, 'ssl_session_cache shared:X:1k;', $req), qr/session cache "shared:X:1k" is too small in /, 'an earlier error comes first');
like(checked($t, $ssl, $server, 'map $uri $m { zone X; }', 'limit_req_zone $m zone=Y:1m rate=1r/s;'), qr/test is successful/, 'one use twice');

sub checked {
	my ($t, @parts) = @_;
	my $d = $t->testdir();
	my $globals = $t->test_globals_http();
	$globals =~ s/\n/ /g;

	open my $f, '>', "$d/test.conf" or die "Can't write test.conf: $!\n";
	print $f join("\n", 'events { }', "http { $globals", @parts, '}', '');
	close $f;

	return `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log -g 'pid $d/test.pid;' 2>&1`;
}
