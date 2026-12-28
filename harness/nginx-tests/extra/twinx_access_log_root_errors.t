#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/root.log error;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format f $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/log-$arg_n f;

        location /missing {
            root %%TESTDIR%%/none/;
            return 204;
        }

        location /alias {
            alias %%TESTDIR%%/none/;
            return 204;
        }

        location /file {
            root %%TESTDIR%%/file;
            return 204;
        }

        location /variable {
            root %%TESTDIR%%/$arg_d;
            return 204;
        }

        location /exists {
            root %%TESTDIR%%/dir;
            return 204;
        }
    }
}

EOC

my $d = $t->testdir();
mkdir "$d/dir" or die;
$t->write_file('file', '');

$t->run();

my @missing = ('/missing?n=bad', '/alias?n=bad', '/variable?n=bad&d=gone');
my @file = ('/file?n=bad', '/variable?n=bad&d=file');

http_get($_) for (@missing, @file) x 2, '/exists?n=good', '/variable?n=good&d=dir';

$t->stop();

my @log = split /\n/, $t->read_file('root.log');
my $enoent = '(2: No such file or directory)';
my $enotdir = '(20: Not a directory)';

is(tested("$d/none", $enoent, $missing[0], @log), 2, 'missing root');
is(tested("$d/none/", $enoent, $missing[1], @log), 2, 'missing alias');
is(tested("$d/gone", $enoent, $missing[2], @log), 2, 'missing root with a variable');
is(tested("$d/file", $enotdir, $file[0], @log), 2, 'root is a file');
is(tested("$d/file", $enotdir, $file[1], @log), 2, 'root with a variable is a file');
is(scalar(@log), 10, 'no other line');

ok(!-e "$d/log-bad", 'not logged');
is($t->read_file('log-good'), "/exists?n=good\n/variable?n=good&d=dir\n", 'logged');

sub tested {
	my ($path, $why, $uri, @lines) = @_;
	return scalar grep { /\[error\] \d+#\d+: \*\d+ testing "\Q$path\E" existence failed \Q$why\E while logging request, client: 127.0.0.1, server: localhost, request: "GET \Q$uri\E HTTP\/1.0", host: "localhost"$/ } @lines;
}
