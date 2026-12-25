#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_ssl stream_return stream_limit_conn stream_upstream_zone/);

my $up = "upstream u {\nserver 127.0.0.1:8081;\nzone X 1m;\n}";
my $ssl = 'ssl_session_cache shared:X:1m;';
my $server = "server {\nlisten 127.0.0.1:8080;\n$ssl\nreturn 1;\n}";
my $conn = 'limit_conn_zone $remote_addr zone=X:2m;';
my $protocol = 'limit_conn_zone $protocol zone=X:1m;';

my @refused = (
	'upstream, session cache' => [$up, $ssl], 1,
	'session cache, upstream' => [$ssl, $up], 3,
	'upstream, limit_conn_zone' => [$up, $conn], 1,
	'limit_conn_zone, upstream' => [$conn, $up], 3,
	'session cache, limit_conn_zone' => [$ssl, $conn], 1,
	'limit_conn_zone, session cache' => [$conn, $ssl], 1,
	'upstream, session cache of a server' => [$up, $server], 3,
	'session cache of a server, upstream' => [$server, $up], 3,
	'limit_conn_zone, session cache of a server' => [$conn, $server], 3,
	'session cache of a server, limit_conn_zone' => [$server, $conn], 1,
	'limit_conn_zone by a variable of stream, upstream' => [$protocol, $up], 3,
);

$t->plan(@refused / 3 + 2);
$t->write_file('error.log', '');

while (my ($name, $parts, $line) = splice @refused, 0, 3) {
	my $at = 2 + ($parts->[0] =~ tr/\n//) + 1 + $line;
	like(checked($t, @$parts), qr/\[emerg\] (?:\d+#\d+: )?the shared memory zone "X" is already declared for a different use in \S+test\.conf:$at$/m, $name);
}

like(checked($t, 'ssl_session_cache shared:X:1k;', $conn), qr/session cache "shared:X:1k" is too small in /, 'an earlier error comes first');
like(checked($t, $ssl, $server, 'limit_conn_zone $protocol zone=Y:1m;'), qr/test is successful/, 'one use twice');

sub checked {
	my ($t, @parts) = @_;
	my $d = $t->testdir();
	my $globals = $t->test_globals_stream();
	$globals =~ s/\n/ /g;

	open my $f, '>', "$d/test.conf" or die "Can't write test.conf: $!\n";
	print $f join("\n", 'events { }', "stream { $globals", @parts, '}', '');
	close $f;

	return `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log -g 'pid $d/test.pid;' 2>&1`;
}
