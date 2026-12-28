#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http rewrite map/);

my $repeat = 'quantifier does not follow a repeatable item';
my $posix = 'POSIX named classes are supported only within a class';
my $big = 'number too big in {} quantifier';

my @refused = (
	['^*.example.com$', $repeat, '*.example.com$'],
	['a**', $repeat, '*'],
	['a{2}{3}', $repeat, '}'],
	['a{2}*', $repeat, '*'],
	['a+*', $repeat, '*'],
	['$*a', $repeat, '*a'],
	['\p{L}**', $repeat, '*'],
	['(?u)', 'unrecognized character after (? or (?-', 'u)'],
	['[:alpha:]', $posix, '[:alpha:]'],
	['a{99999}', $big, '}'],
);

my @accepted = ('a++', '(a+)*', '(^)*a', '[:alpha]', '[[:alpha:]]', '\p{L}+',
	'(?U)a+', '\Qa**\E', 'a{65535}', '(?x)a+ ?', 'a\Q\E*');

my @places = (
	['server_name', 'server { listen 127.0.0.1:8080; server_name "~%s"; }'],
	['location', 'server { listen 127.0.0.1:8080; location ~ "%s" { } }'],
	['rewrite', 'server { listen 127.0.0.1:8080; rewrite "%s" /x; }'],
	['if', 'server { listen 127.0.0.1:8080; if ($uri ~ "%s") { } }'],
	['map', 'map $uri $x { "~%s" 1; }'],
);

$t->plan(@refused + @accepted + @places);

is(said($t, $places[1][1], $_->[0]), message(@$_), "refused $_->[0]")
	for @refused;
is(said($t, $places[1][1], $_), '', "accepted $_") for @accepted;
is(said($t, $_->[1], $refused[0][0]), message(@{$refused[0]}),
	"refused in $_->[0]") for @places;

sub message {
	my ($re, $reason, $rest) = @_;
	return "pcre2_compile() failed: $reason in \"$re\" at \"$rest\"";
}

sub said {
	my ($t, $place, $re) = @_;
	my $d = $t->testdir();

	(my $written = $re) =~ s/\\/\\\\/g;
	my $conf = sprintf $place, $written;

	$t->write_file_expand('test.conf', <<"END");
%%TEST_GLOBALS%%
events { }
http {
    %%TEST_GLOBALS_HTTP%%
    $conf
}
END

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t') or POSIX::_exit(1);
	}

	for (1 .. 200) {
		last if waitpid($pid, WNOHANG) == $pid;
		select undef, undef, undef, 0.05;
		kill 'KILL', $pid if $_ == 200;
	}
	my $status = $?;

	my ($text) = $t->read_file('test.err')
		=~ /\[emerg\] (?:\d+#\d+: )?(.*?)(?: in \S+test\.conf:\d+)?$/m;

	return $text if defined $text;
	return $status ? "status $status" : '';
}
