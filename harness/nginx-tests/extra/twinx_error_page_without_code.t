#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

$t->write_file('error.log', '');
mkdir $t->testdir() . '/logs';
$t->write_file_expand('temp.conf', "%%TEST_GLOBALS_HTTP%%\n");

my @cases = (
	['= /x', 'invalid value "=" in D/test.conf:4'],
	['=200 /x', 'invalid value "=200" in D/test.conf:4'],
	['=x /x', 'invalid value "=x" in D/test.conf:4'],
	['404 = /x', 'ok'],
	['404 =200 /x', 'ok'],
	['404 /x', 'ok'],
);

my @ways = $twinx ? ('-t', 'check') : ('-t');

$t->plan(@cases * @ways);

for my $case (@cases) {
	my ($args, $want) = @$case;
	for my $way (@ways) {
		is(said($t, $args, $way), $want, "$way, error_page $args");
	}
}

sub said {
	my ($t, $args, $way) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', <<EOF);
events { }
http { include temp.conf;
    server { listen 127.0.0.1:8080;
        error_page $args;
    }
}
EOF

	my $out = $way eq '-t'
		? `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -g 'pid nginx.pid;' -t 2>&1`
		: `$Test::Nginx::NGINX check $d/test.conf 2>&1`;
	my $passed = $? == 0;
	$out =~ s/\Q$d\E\/?/D\//g;

	return 'ok' if $passed && ($way ne '-t' || $out =~ /test is successful/);
	return $1 if $way ne '-t' && $out =~ /^twinx: (.*)$/m;
	return $1 if $out =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m;
	return "failed: $out";
}

###############################################################################
