#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache stream/);
my $f = $t->testdir() . "/test.conf";

my $max = '9223372036854775807';
my @accepted = ('0', '5', '5s', '5m', '1h', '1d', '1m30s', '1m30', $max,
	'106751991167300d');
my @refused = ('', 's', '5ss', '5ms', '30s1m', '1m1m', '-1',
	'9223372036854775808', '106751991167301d');
my @counts = ('weight=5s', 'max_fails=3s', 'max_conns=2s');

my @others = (
	['access_log a.log combined buffer=0', 'invalid buffer size "0"'],
	['access_log a.log combined gzip buffer=0k',
		'invalid buffer size "0k"'],
	['access_log a.log combined buffer=4k flush=0',
		'invalid flush time "0"'],
	['access_log a.log combined buffer=4k flush=0ms',
		'invalid flush time "0ms"'],
	['proxy_cache_path c keys_zone=A:1m inactive=1h1h',
		'invalid inactive value "inactive=1h1h"'],
	['open_file_cache max=5 inactive=1s1s',
		'invalid "open_file_cache" parameter "inactive=1s1s"'],
	['open_log_file_cache max=5 valid=1m1m',
		'invalid "open_log_file_cache" parameter "valid=1m1m"'],
	['resolver 127.0.0.1 valid=1m1m', 'invalid parameter: valid=1m1m'],
	['expires 1h1h', '"expires" directive invalid value'],
);

$t->plan(2 * (@accepted + @refused + @counts) + @others);

$t->write_file('error.log', '');

for my $block ('http', 'stream') {
	for my $value (@accepted) {
		like(tested($t, upstream($block, "fail_timeout=$value")),
			qr/test is successful/, "$block fail_timeout=$value");
	}

	for my $param ((map { "fail_timeout=$_" } @refused), @counts) {
		is(refused($t, upstream($block, $param)),
			"invalid parameter \"$param\" in $f:5", "$block $param");
	}
}

for my $case (@others) {
	my ($directive, $error) = @$case;
	is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    $directive;\n}\n"),
		"$error in $f:4", $directive);
}

sub upstream {
	my ($block, $param) = @_;
	my $globals = $block eq 'http' ? '%%TEST_GLOBALS_HTTP%%' : '';
	return "pid test.pid;\nevents { }\n$block {\n    upstream u {\n"
		. "        server 127.0.0.1:8081 $param;\n    }\n    $globals\n}\n";
}

sub tested {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', $conf);
	return `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
}

sub refused {
	my ($t, $conf) = @_;
	my $err = tested($t, $conf);
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
