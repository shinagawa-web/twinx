#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');

my $ok = 'test is successful';
my $options = 'duplicate listen options for';
my $suspicious = 'has suspicious symbols';

my @cases = (
	['server name with a star and a slash',
		names_conf('*/x'), "server name \"*/x\" is invalid in $f:5"],
	['server name of a star alone', names_conf('*'), "server name \"*\" is invalid in $f:5"],
	['server name of a star and a dot', names_conf('*.'), "server name \"*.\" is invalid in $f:5"],
	['server name with a star before a letter',
		names_conf('*a.example'), "server name \"*a.example\" is invalid in $f:5"],
	['server name of a dot alone', names_conf('.'), "server name \".\" is invalid in $f:5"],
	['warning for a name before an invalid one',
		names_conf('a.example/x */x'),
		"server name \"a.example/x\" $suspicious in $f:5\nserver name \"*/x\" is invalid in $f:5"],
	['valid wildcards and a name with a slash',
		names_conf('*.a.example .b.example c.example/x'),
		"server name \"c.example/x\" $suspicious in $f:5\n$ok"],
	['backlog twice on one address',
		listen_conf("listen 127.0.0.1:8090 backlog=10;", "listen 127.0.0.1:8090 backlog=20;"),
		"$options 127.0.0.1:8090 in $f:9"],
	['bind, then reuseport on one address',
		listen_conf("listen 127.0.0.1:8090 bind;", "listen 127.0.0.1:8090 reuseport;"),
		"$options 127.0.0.1:8090 in $f:9"],
	['options before a duplicate default server',
		listen_conf("listen 127.0.0.1:8090 bind default_server;", "listen 127.0.0.1:8090 backlog=5 default_server;"),
		"$options 127.0.0.1:8090 in $f:9"],
	['options, then a plain listen on one address',
		listen_conf("listen 127.0.0.1:8090 backlog=10;", "listen 127.0.0.1:8090;"),
		$ok],
	['options on udp and tcp of one address',
		listen_conf("listen 127.0.0.1:8090 udp bind;", "listen 127.0.0.1:8090 bind;"), $ok],
	['options on two addresses of one port',
		listen_conf("listen 127.0.0.1:8090 bind;", "listen 127.0.0.2:8090 bind;"), $ok],
	['options on two ports',
		listen_conf("listen 127.0.0.1:8090 backlog=10;", "listen 127.0.0.1:8091 backlog=10;"), $ok],
);

$t->plan(scalar @cases);

is(said($t, $_->[1]), $_->[2], $_->[0]) for @cases;

sub names_conf {
	my ($names) = @_;
	return "events { }\nstream {\n    server {\n        listen 127.0.0.1:8090;\n"
		. "        server_name $names;\n        return x;\n    }\n}\n%%TEST_GLOBALS%%\n";
}

sub listen_conf {
	my (@listens) = @_;
	my $n = 0;
	my $servers = join '', map { $n++; "    server {\n        $_\n        server_name s$n;\n        return x;\n    }\n" } @listens;
	return "events { }\nstream {\n$servers}\n%%TEST_GLOBALS%%\n";
}

sub said {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	my @lines = $err =~ /\[(?:warn|emerg)\] (?:\d+#\d+: )?(.*)$/mg;
	push @lines, $1 if $err =~ /(test is successful)/;
	return @lines ? join("\n", @lines) : $err;
}

###############################################################################
