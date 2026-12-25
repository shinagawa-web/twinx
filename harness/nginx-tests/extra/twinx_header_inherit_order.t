#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    add_header X-A http;
    add_trailer X-T http;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header_inherit merge;
        add_trailer_inherit merge;
        add_header Last-Modified "Mon, 01 Jan 2024 00:00:00 GMT";
        add_header ETag '"outer"';
        add_header X-A server;
        add_trailer X-T server;

        location / {
            add_header Last-Modified "Tue, 02 Jan 2024 00:00:00 GMT";
            add_header ETag '"inner"';
            add_header X-A one;
            add_header X-A two;
            add_trailer X-T one;
            add_trailer X-T two;
        }

        location /none {
            alias %%TESTDIR%%/f;
        }
    }
}

EOC

$t->write_file('f', 'SEE-THIS');
$t->run();

my $r = get('/f');

is(values_of($r, 'X-A'), 'one, two, server, http', 'headers, inner level first');
is(values_of($r, 'X-T'), 'one, two, server, http', 'trailers, inner level first');
is(values_of($r, 'Last-Modified'), 'Mon, 01 Jan 2024 00:00:00 GMT', 'outer Last-Modified');
is(values_of($r, 'ETag'), '"outer"', 'outer ETag');

$r = get('/none');

is(values_of($r, 'X-A'), 'server, http', 'headers, no own ones');
is(values_of($r, 'X-T'), 'server, http', 'trailers, no own ones');

sub get {
	my ($uri) = @_;
	return http("GET $uri HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
}

sub values_of {
	my ($r, $name) = @_;
	return join ', ', ($r // '') =~ /^\Q$name\E: (.*?)\x0d$/mg;
}
