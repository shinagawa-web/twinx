#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map proxy rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types { text/css css; text/html html; }

    map $sent_http_content_type $e {
        default   off;
        text/css  max;
    }

    map $sent_http_x_late $late {
        default  off;
        yes      max;
    }

    log_format e '$uri $e';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/e.log e;

        expires $e;
        add_header X-E "$e $sent_http_cache_control";

        location / { }
        location /up/ { proxy_pass http://127.0.0.1:8081/; }
        location /return { default_type text/css; return 200 ok; }
        location /missing { default_type text/css; return 404; }

        location /late/ {
            alias %%TESTDIR%%/;
            expires $late;
            add_header X-Late yes;
            add_header X-E $late;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log off;
    }
}

EOC

$t->write_file('a.css', 'css');
$t->write_file('a.html', 'html');
$t->run();

my $max = 'Thu, 31 Dec 2037 23:55:55 GMT|max-age=315360000';

is(seen('/a.css'), "$max|max max-age=315360000", 'file');
is(seen('/a.html'), '||off ', 'file, default');
is(seen('/up/a.css'), "$max|max max-age=315360000", 'proxied');
is(seen('/up/a.html'), '||off ', 'proxied, default');
is(seen('/return'), "$max|max max-age=315360000", 'return');
is(seen('/missing'), '||', 'not for 404');
is(seen('/late/a.css'), '||off', 'before add_header');

$t->stop();

is(join(' ', grep { !/missing|late/ } split /\n/, $t->read_file('e.log')),
	'/a.css max /a.html off /up/a.css max /up/a.html off /return max',
	'kept for the log');

sub seen {
	my ($uri) = @_;
	my $r = http_get($uri);
	return join '|', map { $r =~ /^$_: (.*?)\r$/m ? $1 : '' }
		qw/Expires Cache-Control X-E/;
}
