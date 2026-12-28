#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/);

my $unknown = "listen 127.0.0.1:8080;\nreturn 200 \$nosuch;";
my $first = "listen 127.0.0.1:8080;\ngzip maybe;\nkeepalive_timeout x;";
my $gzip = 'invalid value "maybe" in "gzip" directive, it must be "on" or "off"';

my @cases = (
	['unknown variable', "server {\n$unknown\n}\n}",
		'', 'unknown "nosuch" variable'],
	['first of two errors', "server {\n$first\n}\n}",
		'', "$gzip in nginx.conf:5"],
	['error before the end of an open block', "server {\n$first\n",
		'', "$gzip in nginx.conf:5"],
	['unknown variable in an included file', "include \"a in b.conf\";\n}",
		"server {\n$unknown\n}\n", 'unknown "nosuch" variable'],
	['first of two errors in an included file',
		"include \"a in b.conf\";\n}",
		"server {\n$first\n}\n", "$gzip in a in b.conf:3"],
	['included file before an error in the main one',
		"include \"a in b.conf\";\nkeepalive_timeout x;\n}",
		"gzip maybe;\n", "$gzip in a in b.conf:1"],
);

$t->plan(scalar @cases);

mkdir($t->testdir() . '/sites in use');

for my $case (@cases) {
	my ($name, $http, $included, $want) = @$case;
	is(said($t, $http, $included), $want, $name);
}

###############################################################################

sub said {
	my ($t, $http, $included) = @_;
	my $d = $t->testdir() . '/sites in use';

	$t->write_file('sites in use/nginx.conf', "events { }\nhttp {\n$http");
	$t->write_file('sites in use/a in b.conf', $included);

	open my $run, '-|', 'sh', '-c', 'exec "$0" "$@" 2>&1',
		$Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
		'-e', '../error.log', '-t' or die "Can't run: $!\n";
	my $out = join '', <$run>;
	close $run;

	my ($said) = $out =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m;
	return $out unless defined $said;
	$said =~ s/ in \Q$d\E\// in /;
	return $said;
}

###############################################################################
