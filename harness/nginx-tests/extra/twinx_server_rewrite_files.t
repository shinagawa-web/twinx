#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(15);

my $temps = "client_body_temp_path %%TESTDIR%%/client_body_temp;\n";
$temps .= "    proxy_temp_path %%TESTDIR%%/proxy_temp;\n" if $t->has_module('proxy');
$temps .= "    fastcgi_temp_path %%TESTDIR%%/fastcgi_temp;\n" if $t->has_module('fastcgi');
$temps .= "    uwsgi_temp_path %%TESTDIR%%/uwsgi_temp;\n" if $t->has_module('uwsgi');
$temps .= "    scgi_temp_path %%TESTDIR%%/scgi_temp;\n" if $t->has_module('scgi');

(my $conf = <<'END') =~ s/%%TEMPS%%/$temps/;

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    access_log off;
    %%TEMPS%%

    server {
        listen       127.0.0.1:8080;
        server_name  return;
        root %%TESTDIR%%/link;
        return 200 "[$request_filename] [$document_root] [$realpath_root]";
        location / { root /other; }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  variable;
        root %%TESTDIR%%/$arg_d;
        return 200 "[$request_filename] [$document_root] [$realpath_root]";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  filename;
        root %%TESTDIR%%/www;
        if (!-e $request_filename) { rewrite ^ /index.php last; }
        location / { }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  document;
        root %%TESTDIR%%/www;
        if (!-e $document_root$uri) { rewrite ^ /index.php last; }
        location / { }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  file;
        root %%TESTDIR%%/www;
        if (-f $request_filename) { return 200 "file"; }
        location / { return 200 "none"; }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  set;
        root %%TESTDIR%%/www;
        set $f $request_filename;
        location / { root /other; return 200 "[$f] [$request_filename]"; }
        location /al/ { alias /alias/; return 200 "[$f] [$request_filename]"; }
        location /again { root /other; try_files /none /al/b; }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  rewrite;
        root %%TESTDIR%%/www;
        rewrite ^/r$ $document_root/x;
        rewrite ^/s$ /s2;
        set $f $request_filename;
        return 200 "[$uri] [$f]";
    }
}

END

$t->write_file_expand('nginx.conf', $conf);

my $d = $t->testdir();
mkdir("$d/$_") for qw/www html/;
symlink("$d/www", "$d/link");
$t->write_file('www/a.txt', 'A');
$t->write_file('www/index.php', 'INDEX');

$t->run();

is(body('return', '/a.txt'), "[$d/link/a.txt] [$d/link] [$d/www]", 'return');
is(body('variable', '/a.txt?d=www'), "[$d/www/a.txt] [$d/www] [$d/www]", 'variable in root');
is(body('filename', '/a.txt'), 'A', 'if request_filename, file');
is(body('filename', '/none'), 'INDEX', 'if request_filename, no file');
is(body('document', '/a.txt'), 'A', 'if document_root, file');
is(body('document', '/none'), 'INDEX', 'if document_root, no file');
is(body('file', '/a.txt'), 'file', 'if -f, file');
is(body('file', '/none'), 'none', 'if -f, no file');
is(body('set', '/a.txt'), "[$d/www/a.txt] [/other/a.txt]", 'set');
is(body('set', '/al/b'), "[$d/www/al/b] [/alias/b]", 'set, alias in the location');
is(body('set', '/again'), "[$d/www/al/b] [/alias/b]", 'set again after try_files');
is(body('rewrite', '/r'), "[$d/www/x] [$d/www$d/www/x]", 'rewrite');
is(body('rewrite', '/s'), "[/s2] [$d/www/s2]", 'set after rewrite');

$t->stop();
$t->write_file_expand('nginx.conf', conf($temps, ''));
$t->run();
is(body('any', '/a.txt'), "[$d/html/a.txt] [$d/html] [$d/html]", 'no root');

$t->stop();
$t->write_file_expand('nginx.conf', conf($temps, 'root %%TESTDIR%%/www;'));
$t->run();
is(body('any', '/a.txt'), "[$d/www/a.txt] [$d/www] [$d/www]", 'root of http');

sub body {
	my ($host, $uri) = @_;
	my $r = http("GET $uri HTTP/1.0\r\nHost: $host\r\n\r\n");
	return $r =~ /\r\n\r\n(.*)/s ? $1 : $r;
}

sub conf {
	my ($temps, $root) = @_;
	return <<"END";
%%TEST_GLOBALS%%
daemon off;
events { }
http {
    access_log off;
    $temps
    $root
    server {
        listen 127.0.0.1:8080;
        return 200 "[\$request_filename] [\$document_root] [\$realpath_root]";
    }
}
END
}
