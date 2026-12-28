#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http stream stream_return/)->plan(11);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/crit.log crit;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format f $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain {
            access_log %%TESTDIR%%/$arg_n f;
            return 204;
        }

        location /cached {
            access_log %%TESTDIR%%/$arg_n f;
            open_log_file_cache max=10 valid=1s;
            return 204;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format f stream;

    server {
        listen      127.0.0.1:8081;
        return      ok;
        access_log  %%TESTDIR%%/none/$server_port f;
    }

    server {
        listen      127.0.0.1:8082;
        return      ok;
        access_log  %%TESTDIR%%/none/$server_port f;
        open_log_file_cache max=10;
    }
}

EOC

my $d = $t->testdir();
mkdir "$d/dir" or die;

$t->run();

for my $uri (qw/plain cached/) {
	http_get("/$uri?n=$_") for qw!none/a none/a dir dir good!;
}

stream('127.0.0.1:' . port($_))->read() for 8081, 8081, 8082, 8082;

http_get('/cached?n=moved');
select undef, undef, undef, 2.1;
unlink "$d/moved" or die;
http_get('/cached?n=moved') for 1 .. 2;

$t->stop();
$t->write_file('error.log', '');

my @log = split /\n/, $t->read_file('crit.log');

for my $uri (qw/plain cached/) {
	is(http_lines("open() \"$d/none/a\" failed (2: No such file or directory)",
		"/$uri?n=none/a", @log), 2, "$uri, no directory");
	is(http_lines("open() \"$d/dir\" failed (21: Is a directory)",
		"/$uri?n=dir", @log), 2, "$uri, a directory");
}

for my $port (port(8081), port(8082)) {
	my $re = qr!open\(\) "\Q$d\E/none/$port" failed \(2: No such file or directory\)!;
	is(scalar(grep { /\[crit\] \d+#\d+: \*\d+ $re.*, client: 127.0.0.1, server: 127.0.0.1:$port/ } @log),
		2, "stream $port");
}

is(http_lines("stat() \"$d/moved\" failed (2: No such file or directory)",
	'/cached?n=moved', @log), 1, 'cached, removed');
is($t->read_file('moved'), "/cached?n=moved\n", 'cached, created again');

is($t->read_file('good'), "/plain?n=good\n/cached?n=good\n", 'opened');
is(scalar(grep { /"\Q$d\E\/good"/ } @log), 0, 'opened, nothing logged');
is(scalar(@log), 13, 'no other line');

sub http_lines {
	my ($message, $uri, @lines) = @_;
	return scalar grep { /\[crit\] \d+#\d+: \*\d+ \Q$message\E while logging request, client: 127.0.0.1, server: localhost, request: "GET \Q$uri\E HTTP\/1.0", host: "localhost"$/ } @lines;
}
