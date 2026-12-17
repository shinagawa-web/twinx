#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map/)->plan(15);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $uri $m {
        ~^/f/(.)(.*)$  $2;
        default        "";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/f/(.*)$ {
            alias %%TESTDIR%%/bar/;
            try_files /$1$m /$1 =404;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location ~ ^/f/(.*)$ {
            alias %%TESTDIR%%/bar/;
            try_files /$1$m$1 =404;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location /f/ {
            alias %%TESTDIR%%/bar/;
            try_files /f/$1$m$1 $1$m =404;
        }
    }
}

END

my $d = $t->testdir();

mkdir("$d/bar");
mkdir("$d/bar/x");
$t->write_file("bar/$_", "bar/$_") for qw/
	a c aa cc bc cb bcb bcc bca abc abca abcbc
	abcdefgh abcdefgha bcdefgha abcdefghbcdefgh x\/bc
/;

$t->run();

is(got('/f/abc', 8080), 'bar/abc', 'capture then map');
is(got('/f/bc', 8080), 'bar/bc', 'capture then map, short');
is(got('/f/abcdefgh', 8080), 'bar/abcdefgh', 'capture then map, long');
is(got('/f//abc', 8080), 'bar/abc', 'capture then map, double slash');
is(got('/f/x/bc', 8080), 'bar/x/bc', 'capture then map, directory');

is(got('/f/abc', 8081), 'bar/abca', 'capture, map, capture');
is(got('/f/bc', 8081), 'bar/bcb', 'capture, map, capture, short');
is(got('/f/abcdefgh', 8081), 'bar/abcdefgha',
	'capture, map, capture, long');
is(got('/f//abc', 8081), 'bar/abca', 'capture, map, capture, double slash');

is(got('/f/abc', 8082), 'bar/abca', 'prefix, capture then map');
is(got('/f/bc', 8082), 'bar/bcb', 'prefix, capture then map, short');
is(got('/f/abcdefgh', 8082), 'bar/abcdefgha',
	'prefix, capture then map, long');
is(got('/f//abc', 8082), 'bar/abca', 'prefix, capture then map, double slash');
is(got('/f/a', 8082), 'bar/aa', 'prefix, capture then map, one letter');
is(got('/f/c', 8082), 'bar/cc', 'prefix, capture then map, other letter');

sub got {
	my ($uri, $port) = @_;
	my $r = http(<<EOR, PeerAddr => "127.0.0.1:" . port($port));
GET $uri HTTP/1.0
Host: localhost

EOR
	return 'no answer' unless defined $r;
	my ($status) = $r =~ m!^HTTP/\S+ (\d+)!;
	return $status unless defined $status && $status eq '200';
	return $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : $r;
}
