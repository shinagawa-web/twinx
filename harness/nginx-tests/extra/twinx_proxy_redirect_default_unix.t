#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite unix/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    absolute_redirect off;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://unix:%%TESTDIR%%/s;
        }
        location /uri/ {
            proxy_pass http://unix:%%TESTDIR%%/s:/;
        }
        location /default/ {
            proxy_pass http://unix:%%TESTDIR%%/s:/;
            proxy_redirect default;
        }
        location /case/ {
            proxy_pass HTTP://unix:%%TESTDIR%%/s:/;
        }
    }

    server {
        listen       unix:%%TESTDIR%%/s;
        server_name  localhost;

        location /localhost {
            return 302 http://localhost/x;
        }
        location /plain {
            return 302 http://unix:%%TESTDIR%%/s/x;
        }
        location /colon {
            return 302 http://unix:%%TESTDIR%%/s:/x;
        }
    }
}

END

$t->run();

my $url = 'http://unix:' . $t->testdir() . '/s';

is(location('/localhost'), 'http://localhost/x', 'no uri, localhost');
is(location('/plain'), '/x', 'no uri, url as written');
is(location('/colon'), "$url:/x", 'no uri, url with a colon');

is(location('/uri/localhost'), 'http://localhost/x', 'uri, localhost');
is(location('/uri/plain'), "$url/x", 'uri, url without a colon');
is(location('/uri/colon'), '/uri/x', 'uri, url as written');

is(location('/default/localhost'), 'http://localhost/x', 'default, localhost');
is(location('/default/colon'), '/default/x', 'default, url as written');

is(location('/case/colon'), "$url:/x", 'scheme in upper case');

sub location {
	my ($uri) = @_;
	my $r = http_get($uri) || '';
	return $r =~ /^Location: (.*?)\x0d$/mi ? $1 : "no Location: $r";
}
