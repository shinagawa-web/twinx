#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

open my $table, '<', 'twinx_conf_syntax.tsv'
	or die "Can't open twinx_conf_syntax.tsv: $!\n";
chomp(my @rows = <$table>);
close $table;

my $marked = $ENV{NGINX_TESTS_ROWS};
@rows = grep { ((split /\t/)[4] // '') eq $marked } @rows if $marked;

my $t = Test::Nginx->new()->has(qw/http/)->plan(scalar @rows);
my $d = $t->testdir();

$t->write_file('error.log', '');

foreach my $row (@rows) {
	my ($name, $line, $message, $input) = split /\t/, $row;
	$input =~ s/<([^*]+)\*(\d+)>/$1 x $2/ge;
	$input =~ s/\\n/\n/g;
	$input =~ s/\\r/\r/g;

	is(refused($t, $input), "$message in $d/test.conf:$line", $name);
}

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
