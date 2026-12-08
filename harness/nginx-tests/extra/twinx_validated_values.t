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

my $t = Test::Nginx->new()->has(qw/http http_v2 gunzip/);

my @texts = (
	'pcre_jit not on or off' => '{ pcre_jit 1; events { } }',
	'emerg invalid value "1" in "pcre_jit" directive, it must be "on" or "off"',
	'pcre_jit in http' => 'pcre_jit on;',
	'emerg "pcre_jit" directive is not allowed here',
	'pcre_jit given twice' => '{ pcre_jit on; pcre_jit off; events { } }',
	'emerg "pcre_jit" directive is duplicate',
	'http2_recv_buffer_size not a size' => 'http2_recv_buffer_size x;',
	'emerg "http2_recv_buffer_size" directive invalid value',
	'http2_recv_buffer_size of 16 bytes' => 'http2_recv_buffer_size 16;',
	'emerg "http2_recv_buffer_size" directive value is too small',
	'http2_recv_buffer_size in server'
		=> 'server { listen 127.0.0.1:8080; http2_recv_buffer_size 64k; }',
	'emerg "http2_recv_buffer_size" directive is not allowed here',
	'http2_streams_index_size not a number' => 'http2_streams_index_size x;',
	'emerg "http2_streams_index_size" directive invalid number',
	'http2_streams_index_size of 0' => 'http2_streams_index_size 0;',
	'emerg "http2_streams_index_size" directive must be a power of two',
	'http2_streams_index_size of 6 in server'
		=> 'server { listen 127.0.0.1:8080; http2_streams_index_size 6; }',
	'emerg "http2_streams_index_size" directive must be a power of two',
	'gunzip_buffers of no buffers' => 'gunzip_buffers 0 4k;',
	'emerg "gunzip_buffers" directive invalid value',
	'gunzip_buffers size not a size' => 'gunzip_buffers 4 x;',
	'emerg "gunzip_buffers" directive invalid value',
	'gunzip_buffers with one value' => 'gunzip_buffers 4;',
	'emerg invalid number of arguments in "gunzip_buffers" directive',
	'debug_connection of an address' => '{ events { debug_connection 127.0.0.1; } }',
	'warn "debug_connection" is ignored, you need to rebuild nginx using --with-debug option to enable it',
	'debug_connection of no address' => '{ events { debug_connection not-an-address; } }',
	'warn "debug_connection" is ignored, you need to rebuild nginx using --with-debug option to enable it',
	'debug_connection in http' => 'debug_connection 127.0.0.1;',
	'emerg "debug_connection" directive is not allowed here',
);

$t->plan(@texts / 3);

while (my ($name, $conf, $text) = splice @texts, 0, 3) {
	is(said($t, $conf =~ /^\{(.*)\}$/ ? $1 : "events { } http { %%TEST_GLOBALS_HTTP%% $conf }"),
		$text, $name);
}

sub said {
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

	my $err = $t->read_file('test.err');
	return $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? "$1 $2" : $err;
}
