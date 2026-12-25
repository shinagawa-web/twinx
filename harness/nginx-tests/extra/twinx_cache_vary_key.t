#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    proxy_cache_key    $uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_valid 200 1m;
            add_header X-C $upstream_cache_status;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header Vary Accept-Encoding;
            return 200 "$request_uri $http_accept_encoding";
        }
    }
}

END

$t->run();

is(state('/x', 'br'), 'MISS /x br', 'first');
is(state('/x%0Aaccept-encoding:gzip%0A', 'gzip'),
	'MISS /x%0Aaccept-encoding:gzip%0A gzip', 'key with the text of a variant');
is(state('/x', 'gzip'), 'MISS /x gzip', 'variant');
is(state('/x', 'gzip'), 'HIT /x gzip', 'variant again');

is(state('/y', 'br'), 'MISS /y br', 'first, other way round');
is(state('/y', 'gzip'), 'MISS /y gzip', 'variant, other way round');
is(state('/y%0Aaccept-encoding:gzip%0A', 'gzip'),
	'MISS /y%0Aaccept-encoding:gzip%0A gzip',
	'key with the text of a variant, other way round');
is(state('/y%0Aaccept-encoding:gzip%0A', 'gzip'),
	'HIT /y%0Aaccept-encoding:gzip%0A gzip', 'key again');

sub state {
	my ($uri, $encoding) = @_;
	my $r = http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Accept-Encoding: $encoding

EOF
	my ($status) = $r =~ /^X-C: (\S+)/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
	return "$status $body";
}
