#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @cases = (
	['/root/a.txt', 200, 1, 'root'],
	['/root/none', 404, 1, 'root, missing file'],
	['/root/a.txt?d=none', 404, 0, 'missing root'],
	['/alias/a.txt', 200, 1, 'alias'],
	['/alias/none', 404, 1, 'alias, missing file'],
	['/alias/a.txt?d=none', 404, 0, 'missing alias'],
	['/regex/site/a.txt', 200, 1, 'alias by regex'],
	['/regex/site/none', 404, 0, 'alias by regex, missing file'],
	['/regex/site/sub', 301, 1, 'alias by regex, directory'],
	['/return/site/a.txt', 200, 0, 'alias by regex, file not opened'],
	['/return/site/sub', 200, 1, 'alias by regex, directory not opened'],
	['/page/site/a.txt', 200, 0, 'alias by regex, error page'],
	['/post/site/a.txt', 405, 1, 'alias by regex, POST'],
);

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(2 * @cases);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format test $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set $dir site;
        if ($arg_d) {
            set $dir $arg_d;
        }

        access_log %%TESTDIR%%/log-$arg_n.log test;

        location /root/ {
            root %%TESTDIR%%/$dir;
        }

        location /alias/ {
            alias %%TESTDIR%%/$dir/x/;
        }

        location ~ ^/(?:regex|post)/(\w+)/(.*)$ {
            alias %%TESTDIR%%/$1/x/$2;
        }

        location ~ ^/return/(\w+)/(.*)$ {
            alias %%TESTDIR%%/$1/x/$2;
            return 200;
        }

        location ~ ^/page/(\w+)/(.*)$ {
            error_page 403 =200 /shown/$1/$2;
            return 403;
        }

        location ~ ^/shown/(\w+)/(.*)$ {
            alias %%TESTDIR%%/$1/x/$2;
        }
    }
}

EOC

my $d = $t->testdir();
mkdir "$d/$_" for qw{site site/root site/x site/x/sub};
$t->write_file("site/$_/a.txt", 'found') for qw/root x/;

$t->run();

my @status = map { status($cases[$_][0], $_) } 0 .. $#cases;

$t->stop();

for my $n (0 .. $#cases) {
	my ($uri, $status, $logged, $name) = @{$cases[$n]};
	is($status[$n], $status, "$name, status");
	is(lines($t, "log-$n.log"), $logged, "$name, logged");
}

sub status {
	my ($uri, $n) = @_;
	my $method = $uri =~ m{^/post/} ? 'POST' : 'GET';
	$uri .= ($uri =~ /\?/ ? '&' : '?') . "n=$n";
	my $r = http("$method $uri HTTP/1.0\r\nHost: localhost\r\n"
		. "Content-Length: 0\r\n\r\n");
	return $r =~ m{^HTTP/1\.1 (\d+)} ? $1 : 'none';
}

sub lines {
	my ($t, $name) = @_;
	return 0 unless -e $t->testdir() . "/$name";
	return scalar(split /\n/, $t->read_file($name));
}
