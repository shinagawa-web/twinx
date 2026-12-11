#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http fastcgi uwsgi scgi cache rewrite access/)->plan(3);

my $d = $t->testdir();

$t->write_file_expand('key.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path  %%TESTDIR%%/fc  keys_zone=fc:1m;
    uwsgi_cache_path    %%TESTDIR%%/uc  keys_zone=uc:1m;
    scgi_cache_path     %%TESTDIR%%/sc  keys_zone=sc:1m;

    scgi_cache          sc;

    server {
        listen          127.0.0.1:8080;
        fastcgi_cache   fc;

        location / {
            uwsgi_cache uc;

            if ($arg_a) {
                return 404;
            }
        }

        location /k {
            fastcgi_cache_key $uri;
            scgi_cache  off;
        }

        location /s {
            fastcgi_store on;

            limit_except GET {
                deny    all;
            }
        }
    }

    server {
        listen          127.0.0.1:8081;
        scgi_cache_key  $uri;

        location / {
            limit_except GET {
                deny    all;
            }
        }
    }
}

END

my @lines = split /\n/, $t->read_file('key.conf');
my ($end) = grep { $lines[$_ - 1] eq '}' } reverse 1 .. @lines;

my $code = system("$Test::Nginx::NGINX -p $d/ -c key.conf -e key.log -t "
	. ">$d/key.out 2>&1");
my $out = $t->read_file('key.out');

is($code, 0, 'missing cache key, accepted');

my @found;
while ($out =~ /\[warn\] (?:\d+#\d+: )?no "(\w+)_cache_key" for "\1_cache" in \S*key\.conf:(\d+)$/gm) {
	push @found, "$1:$2";
}

my @expected = map { "$_:$end" } ('fastcgi') x 3, ('uwsgi') x 2, ('scgi') x 5;

is(join(' ', @found), join(' ', @expected),
	'missing cache key, in module order at the end of http');
unlike($out, qr/\[emerg\]/, 'missing cache key, no error');
