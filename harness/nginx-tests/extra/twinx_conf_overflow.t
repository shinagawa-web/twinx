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

$t->plan(scalar @cases);

for my $case (@cases) {
	my ($name) = split ' ', $case;
	is(refused($t, "events { }\nhttp {\n    $case;\n}\n"),
		"\"$name\" directive invalid value in $f:3", $case);
}

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
