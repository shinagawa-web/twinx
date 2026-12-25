#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'accept filters are ignored on Linux only') if $^O ne 'linux';

my $t = Test::Nginx->new()->has(qw/http/)->plan(4);
my $f = $t->testdir() . '/test.conf';

$t->write_file('error.log', '');

my $ok = 'test is successful';
my $ignored = 'accept filters "accept_filter=httpready" are not supported on this platform, ignored';
my $filter = 'listen 127.0.0.1:8080 accept_filter=httpready';

is(said($t, "$filter;", "$filter;"), "$ignored in $f:4\n$ignored in $f:8\n$ok",
	'accept_filter in two servers');
is(said($t, "$filter;", 'listen 127.0.0.1:8080 backlog=10;'), "$ignored in $f:4\n$ok",
	'accept_filter, then backlog');
is(said($t, 'listen 127.0.0.1:8080 backlog=10;', "$filter;"), "$ignored in $f:8\n$ok",
	'backlog, then accept_filter');
like(said($t, "$filter backlog=10;", "$filter backlog=10;"),
	qr/^duplicate listen options for 127\.0\.0\.1:8080 in \Q$f\E:8\z/m,
	'accept_filter and backlog in two servers');

sub said {
	my ($t, @listens) = @_;
	my $d = $t->testdir();
	my $n = 0;
	my $servers = join '', map { $n++; "    server {\n        $_\n        server_name s$n;\n    }\n" } @listens;

	$t->write_file_expand('test.conf',
		"events { }\nhttp {\n$servers%%TEST_GLOBALS_HTTP%%\n}\n%%TEST_GLOBALS%%\n");

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	my @lines = $err =~ /\[(?:warn|emerg)\] (?:\d+#\d+: )?(.*)$/mg;
	push @lines, $1 if $err =~ /(test is successful)/;
	return @lines ? join("\n", @lines) : $err;
}
