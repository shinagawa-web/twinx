#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy/);
my $f = $t->testdir() . '/test.conf';

$t->write_file('error.log', '');

my $big = '9223372036854775808';
my @cases = (
	"ssl_session_timeout 213503982334602d",
	"ssl_session_timeout 9223372036854775807s1",
	"open_file_cache_valid 213503982334602d",
	"proxy_temp_path temp $big $big",
	"client_body_temp_path temp $big $big",
	"proxy_temp_path temp 11",
);

my $max = '9223372036854775807';
my @resolvers = ("valid=${big}s", "valid=213503982334602d", "valid=${max}s1");

$t->plan(@cases + @resolvers + 1);

for my $case (@cases) {
	my ($name) = split ' ', $case;
	is(refused($t, "events { }\nhttp {\n    $case;\n}\n"),
		"\"$name\" directive invalid value in $f:3", $case);
}

for my $valid (@resolvers) {
	is(refused($t, "events { }\nhttp {\n    resolver 127.0.0.1 $valid;\n}\n"),
		"invalid parameter: $valid in $f:3", "resolver $valid");
}

like(tested($t, in_http("resolver 127.0.0.1 valid=${max}s;")),
	qr/test is successful/, "resolver valid=${max}s");

sub in_http {
	my ($inner) = @_;
	return "pid test.pid;\nevents { }\nhttp {\n    %%TEST_GLOBALS_HTTP%%\n"
		. "    $inner\n}\n";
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
