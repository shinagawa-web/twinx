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

my $t = Test::Nginx->new()
	->has(qw/http charset split_clients map geo/)
	->has(qw/stream stream_return stream_split_clients stream_map stream_geo/)
	->plan(8);

$t->write_file('split.inc', "50% a;\n* b;\n");
$t->write_file('charset.inc', "80 E2;\n");
$t->write_file('map.inc', "/a b;\n");
$t->write_file('geo.inc', "127.0.0.1/32 b;\n");
$t->write_file('types.inc', "text/plain txt;\n");

refused($t, 'http', 'split_clients $uri $v', 'split.inc',
	'invalid percent value "include"');
refused($t, 'stream', 'split_clients $remote_addr $v', 'split.inc',
	'invalid percent value "include"');
refused($t, 'http', 'charset_map koi8-r windows-1251', 'charset.inc',
	'invalid value "include"');

accepted($t, 'http', 'map $uri $v', 'map.inc');
accepted($t, 'stream', 'map $remote_addr $v', 'map.inc');
accepted($t, 'http', 'geo $v', 'geo.inc');
accepted($t, 'stream', 'geo $v', 'geo.inc');
accepted($t, 'http', 'types', 'types.inc');

sub refused {
	my ($t, $context, $block, $file, $message) = @_;
	my $d = $t->testdir();

	like(said($t, $context, $block, $file),
		qr/\[emerg\] (?:\d+#\d+: )?\Q$message in $d\E\/test\.conf:4$/m,
		"$context $block");
}

sub accepted {
	my ($t, $context, $block, $file) = @_;

	like(said($t, $context, $block, $file), qr/test is successful/,
		"$context $block");
}

sub said {
	my ($t, $context, $block, $file) = @_;
	my $d = $t->testdir();

	my $rest = $context eq 'http'
		? '%%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; }'
		: '%%TEST_GLOBALS_STREAM%% server { listen 127.0.0.1:8081; return ok; }';

	$t->write_file_expand('test.conf', "events { }\n"
		. "$context {\n"
		. "$block {\n"
		. "include $file;\n"
		. "}\n"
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
