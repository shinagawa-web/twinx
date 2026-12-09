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

my $t = Test::Nginx->new()->has(qw/http upstream_keepalive stream stream_return mail/);

my @texts = (
	'keepalive_timeout of two values in an http upstream'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' upstream u { server 127.0.0.1:8081; keepalive_timeout a b; } }',
	'emerg invalid number of arguments in "keepalive_timeout" directive',
	'return of two values in a stream server'
		=> 'events { } stream { server { listen 127.0.0.1:8080; return 444 x; } }',
	'emerg invalid number of arguments in "return" directive',
	'proxy_next_upstream of two values in stream'
		=> 'events { } stream { proxy_next_upstream a b; }',
	'emerg invalid number of arguments in "proxy_next_upstream" directive',
	'server_name of two values in mail'
		=> 'events { } mail { server_name a b; }',
	'emerg invalid number of arguments in "server_name" directive',
	'server with no arguments in an upstream'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%% upstream u { server; } }',
	'emerg invalid number of arguments in "server" directive',
	'gzip given a block'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%% gzip on { } }',
	'emerg directive "gzip" is not terminated by ";"',
	'worker_processes given a block'
		=> 'worker_processes 1 { } events { }',
	'emerg directive "worker_processes" is not terminated by ";"',
	'unknown directive in http'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%% unknown_thing on; }',
	'emerg unknown directive "unknown_thing"',
);

$t->plan(@texts / 3);
$t->write_file('error.log', '');

while (my ($name, $conf, $text) = splice @texts, 0, 3) {
	is(said($t, $conf), $text, $name);
}

sub said {
	my ($t, $conf) = @_;
	my $err = checked($t, $conf);
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}

sub checked {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return $t->read_file('test.err');
}
