#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(8)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_valid any 2s;
            proxy_cache_revalidate on;
            add_header X-C $upstream_cache_status always;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
        }
    }
}

EOC

my $body = join '', map { sprintf "%07d\n", $_ } 1 .. 4000;

$t->write_file('t', $body);
$t->run();

like(http_get('/t'), qr/X-C: MISS/, 'first request');

my @before = files($t);
is(scalar @before, 1, 'one file');

select undef, undef, undef, 3.1;

my $r = http_get('/t');
like($r, qr/X-C: REVALIDATED/, 'revalidated');
ok($r =~ /\r\n\r\n\Q$body\E\z/, 'revalidated body');

my @after = files($t);
is(scalar @after, 1, 'one file after');
is($after[0], $before[0], 'same file');

$r = http_get('/t');
like($r, qr/X-C: HIT/, 'hit');
ok($r =~ /\r\n\r\n\Q$body\E\z/, 'hit body');

sub files {
	my ($t) = @_;
	my $dir = $t->testdir() . '/cache';
	return map { join ' ', $_, (stat $_)[1, 2] } glob("$dir/*");
}
