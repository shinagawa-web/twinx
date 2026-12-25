#!/usr/bin/perl

use warnings;
use strict;

use POSIX ();
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http stream stream_return gzip/)->plan(6);

my $d = $t->testdir();
my $refused = qr/\[emerg\] (?:\d+#\d+: )?invalid compression level "" in \Q$d\E\/test\.conf:5$/m;

like(said($t, 'http', 'access_log a.log combined gzip=;'), $refused, 'http');
like(said($t, 'http', 'access_log a.log combined buffer=4k gzip=;'), $refused,
	'http after buffer');
like(said($t, 'stream', 'access_log a.log test gzip=;'), $refused, 'stream');

like(said($t, 'http', 'access_log a.log combined gzip;'),
	qr/test is successful/, 'http gzip alone');
like(said($t, 'http', 'access_log a.log combined gzip buffer=64k; '
	. 'access_log a.log combined gzip=1 buffer=64k;'),
	qr/test is successful/, 'http gzip alone is level 1');
like(said($t, 'stream', 'access_log a.log test gzip;'),
	qr/test is successful/, 'stream gzip alone');

sub said {
	my ($t, $block, $line) = @_;
	my $d = $t->testdir();

	my $rest = $block eq 'http'
		? '%%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; }'
		: '%%TEST_GLOBALS_STREAM%% server { listen 127.0.0.1:8081; return ok; }';
	my $format = $block eq 'http' ? '' : 'log_format test $status;';

	$t->write_file_expand('test.conf', "events { }\n"
		. "$block {\n"
		. "$format\n"
		. "\n"
		. "$line\n"
		. "$rest\n"
		. "}\n"
		. "%%TEST_GLOBALS%%\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	waitpid($pid, 0);
	return $t->read_file('test.err');
}
