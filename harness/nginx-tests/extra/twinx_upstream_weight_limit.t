#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @refused = ('9223372036854775808', '18446744073709551615');

my $t = Test::Nginx->new()->has(qw/http stream/)->plan(6);

$t->write_file('error.log', '');

for my $block ('http', 'stream') {
	is(syntax($t, $block, '9223372036854775807'), 'ok',
		"$block largest weight");
	is(syntax($t, $block, $_), "invalid parameter \"weight=$_\" in 6",
		"$block weight=$_ refused") for @refused;
}

sub syntax {
	my ($t, $block, $weight) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"END");
pid test.pid;
events { }
$block {
    upstream u {
        server 127.0.0.1:8081;
        server 127.0.0.1:8082 weight=$weight;
    }
}
END

	my $out = `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log 2>&1`;

	return 'ok' if $? == 0;
	return $out =~ /\[emerg\] (?:\d+#\d+: )?(.*? in )\Q$d\E\/test\.conf:(\d+)$/m
		? "$1$2" : $out;
}
