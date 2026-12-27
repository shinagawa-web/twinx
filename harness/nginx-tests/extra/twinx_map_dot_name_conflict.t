#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map stream stream_map/);

my @conflicts = (
	['.example.com', 'example.com'],
	['example.com', '.example.com'],
	['.example.com', '*.example.com'],
	['*.example.com', '.example.com'],
	['.Example.com', 'example.COM'],
);

my @accepted = (
	['hostnames; *.example.com 1;', 'example.com 2;'],
	['hostnames; .example.com 1;', 'www.example.com 2;'],
	['.example.com 1;', 'example.com 2;'],
	['.example.com 1; hostnames;', 'example.com 2;'],
);

$t->plan(2 * (@conflicts + @accepted));

for my $block (qw/http stream/) {
	for my $c (@conflicts) {
		my ($one, $two) = @$c;
		my $key = lc $two;
		like(check($t, $block, "hostnames; $one 1;", "$two 2;"),
			qr/\[emerg\] .*conflicting parameter "\Q$key\E" in \S+nginx\.conf:9$/m,
			"$block $one then $two");
	}

	for my $c (@accepted) {
		like(check($t, $block, @$c), qr/test is successful/,
			"$block @$c accepted");
	}
}

sub check {
	my ($t, $block, $one, $two) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', <<"END");
daemon off;

events {
}

$block {
    map \$remote_addr \$m {
        $one
        $two
    }
}

%%TEST_GLOBALS%%

END

	return scalar `$Test::Nginx::NGINX -t -p $d/ -c nginx.conf -e error.log 2>&1`;
}
