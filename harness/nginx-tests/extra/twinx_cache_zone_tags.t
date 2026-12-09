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

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi cache/);

my $used = 'emerg the shared memory zone "Z" is already declared for a different use';

my @texts = (
	'proxy_cache naming a fastcgi_cache_path zone'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' fastcgi_cache_path c keys_zone=Z:1m;'
		. ' server { listen 127.0.0.1:8080; proxy_cache Z; } }',
	$used,
	'one name in proxy_cache_path and fastcgi_cache_path'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' proxy_cache_path c keys_zone=Z:1m;'
		. ' fastcgi_cache_path d keys_zone=Z:1m; }',
	$used,
	'proxy_cache before a fastcgi_cache_path of its name'
		=> 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. ' proxy_cache Z; fastcgi_cache_path d keys_zone=Z:1m; }',
	$used,
);

$t->plan(@texts / 3 + 1);
$t->write_file('error.log', '');

while (my ($name, $conf, $text) = splice @texts, 0, 3) {
	is(said($t, $conf), $text, $name);
}

like(checked($t, 'events { } http { %%TEST_GLOBALS_HTTP%%'
	. ' proxy_cache_path c keys_zone=Z:1m;'
	. ' server { listen 127.0.0.1:8080; proxy_cache Z; } }'),
	qr/test is successful/, 'proxy_cache naming a proxy_cache_path zone');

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
