#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http limit_conn limit_req stream/);
my $f = $t->testdir() . '/test.conf';

$t->write_file('error.log', '');

my $upstream = "    upstream u {\n        zone u 1m;\n"
	. "        server backend.example.com:8081 resolve;\n    }\n";

my @cases;
for (
	['http', 'limit_conn_zone', ''],
	['http', 'limit_conn_zone', ' $remote_addr'],
	['http', 'limit_req_zone', ''],
	['http', 'limit_req_zone', ' $remote_addr'],
	['http', 'limit_req_zone', ' $remote_addr zone=a:1m'],
	['stream', 'limit_conn_zone', ''],
	['stream', 'limit_conn_zone', ' $remote_addr'],
) {
	my ($block, $name, $args) = @$_;
	push @cases, ["\"$name$args\" in $block",
		"events { }\n$block {\n    $name$args;\n}\n", $name, 3];
}
for my $block (qw/ http stream /) {
	push @cases, ["\"$_\" without arguments before an upstream in $block",
		"events { }\n$block {\n"
		. ($_ eq 'resolver' ? '' : "    resolver 127.0.0.1:8080;\n")
		. "    $_;\n$upstream}\n", $_, $_ eq 'resolver' ? 3 : 4]
		for qw/ resolver resolver_timeout /;
}

$t->plan(scalar @cases);

is(refused($t, $_->[1]), "invalid number of arguments in \"$_->[2]\" "
	. "directive in $f:$_->[3]", $_->[0]) for @cases;

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
