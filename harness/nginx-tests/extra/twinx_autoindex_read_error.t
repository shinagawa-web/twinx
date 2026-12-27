#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Cwd;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http autoindex/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format test "$request_method $status $body_bytes_sent $bytes_sent";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%/www;

        access_log %%TESTDIR%%/test.log test;
        error_log %%TESTDIR%%/info.log info;

        location / {
            autoindex on;
        }

        location /headed/ {
            alias %%TESTDIR%%/www/;
            autoindex on;
            postpone_output 0;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/www");
mkdir("$d/www/dir");
symlink('gone', "$d/www/dir/dangling");
symlink('loop', "$d/www/dir/loop");

my $uri = deep("$d/www", 3990);

$t->run()->plan(8);

like(http_get('/dir/'), qr/ 200 .*dangling.*loop/s, 'broken links');
is(http_get($uri) || '', '', 'no answer');
like(http_head($uri), qr/^HTTP\S+ 200 /, 'HEAD');
like(http_get("/headed$uri"), qr/^HTTP\S+ 200 .*\r\n\r\n$/s, 'postpone_output 0');

$t->stop();

my @lines = split /\n/, $t->read_file('test.log');
is($lines[1], 'GET 200 0 0', 'access log');
like($lines[2], qr/^HEAD 200 0 [1-9]/, 'access log HEAD');
like($lines[3], qr/^GET 200 0 [1-9]/, 'access log postpone_output 0');

is(levels($t, "$d/www$uri" . 'e' x 200), 'crit stat() crit stat()', 'error log');

sub deep {
	my ($dir, $size) = @_;
	my $old = getcwd();
	my $uri = '/';
	my $len = length($dir);
	chdir($dir) or die "chdir: $!";
	while ($len < $size - 1) {
		my $n = $size - $len - 1;
		$n = 200 if $n > 200;
		mkdir('d' x $n) && chdir('d' x $n) or die "mkdir: $!";
		$uri .= 'd' x $n . '/';
		$len += $n + 1;
	}
	open my $fh, '>', 'e' x 200 or die "open: $!";
	close $fh;
	chdir($old);
	return $uri;
}

sub levels {
	my ($t, $path) = @_;
	my $start = substr($path, 0, 1000);
	return join ' ', map { "$_->[0] $_->[1]" . (index($_->[2], $start) ? ' other path' : '') }
		map { /\[(\w+)\] \S+ (?:\*\d+ )?(\w+\(\)) "(.*)\(36: / ? [$1, $2, $3] : () }
		split /\n/, $t->read_file('info.log');
}
