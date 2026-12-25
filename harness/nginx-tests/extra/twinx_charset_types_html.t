#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http charset/)->plan(15);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    types {
        text/html   html;
        text/css    css;
        text/plain  txt;
    }

    charset_map koi8-r windows-1251 {
        C1 E0;
        C2 E1;
    }

    charset windows-1251;
    source_charset koi8-r;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
        }

        location /css/ {
            alias %%TESTDIR%%/;
            charset_types text/css;
        }

        location /both/ {
            alias %%TESTDIR%%/;
            charset_types text/css text/html;
        }

        location /star/ {
            alias %%TESTDIR%%/;
            charset_types *;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        charset_types text/css;

        location / {
        }

        location /own/ {
            alias %%TESTDIR%%/;
            charset_types text/plain;
        }
    }
}

EOC

$t->write_file("a.$_", "\xc1\xc2") for qw/html css txt/;
$t->run();

my $recoded = '; charset=windows-1251 e0e1';

is(answer('/a.html'), "text/html$recoded", 'default types, html');
is(answer('/a.css'), 'text/css c1c2', 'default types, css');

is(answer('/css/a.html'), "text/html$recoded", 'css, html');
is(answer('/css/a.css'), "text/css$recoded", 'css, css');
is(answer('/css/a.txt'), 'text/plain c1c2', 'css, txt');

is(answer('/both/a.html'), "text/html$recoded", 'css and html, html');
is(answer('/both/a.css'), "text/css$recoded", 'css and html, css');

is(answer('/star/a.html'), "text/html$recoded", 'any type, html');
is(answer('/star/a.txt'), "text/plain$recoded", 'any type, txt');

is(answer('/a.html', 8081), "text/html$recoded", 'inherited, html');
is(answer('/a.css', 8081), "text/css$recoded", 'inherited, css');
is(answer('/own/a.html', 8081), "text/html$recoded", 'own list, html');
is(answer('/own/a.css', 8081), 'text/css c1c2', 'own list, css');
is(answer('/own/a.txt', 8081), "text/plain$recoded", 'own list, txt');

is(duplicates($t), 1, 'duplicate MIME type warning');

sub answer {
	my ($uri, $port) = @_;
	my $r = http_get($uri, PeerAddr => '127.0.0.1:' . port($port || 8080));
	return 'no answer' unless defined $r;
	my ($type) = $r =~ /^Content-Type: (.*?)\x0d$/mi;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	return ($type // 'none') . ' ' . unpack('H*', $body // '');
}

sub duplicates {
	my ($t) = @_;
	my $d = $t->testdir();
	my $out = `$Test::Nginx::NGINX -p $d/ -c nginx.conf -e test.log -t 2>&1`;
	return scalar(() = $out =~ /duplicate MIME type "text\/html"/g);
}
