#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @cases = (
	['Example.COM', 'example.com', 'example.com', 'an exact name'],
	['*.Wild.COM', 'a.wild.com', '*.wild.com', 'a leading wildcard'],
	['Tail.Example.*', 'tail.example.org', 'tail.example.*',
		'a trailing wildcard'],
	['.Dot.COM', 'a.dot.com', 'dot.com', 'a leading dot'],
	['~^Re[A-Z]\.net$', 'rex.net', '~^Re[A-Z]\.net$', 'a pattern'],
	['First.org Second.org', 'second.org', 'first.org', 'the first of two'],
);

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(3 * @cases);

my $servers = join "\n", map { <<"EOF" } @cases;
    server {
        listen       127.0.0.1:8080;
        server_name  $_->[0];

        location /name {
            return 200 \$server_name;
        }

        location /redirect {
            server_name_in_redirect on;
            return 302 /to;
        }
    }
EOF

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$servers
}

EOF

$t->run();

for (@cases) {
	my (undef, $host, $name, $text) = @$_;

	like(get('/name', $host), qr/\n\Q$name\E$/, "variable - $text");
	like(get('/redirect', $host), qr!^Location: http://\Q$name\E[:/]!m,
		"redirect - $text");
	get('/missing/file', $host);
	ok(logged($t, "server: $name,"), "error log - $text");
}

sub get {
	my ($uri, $host) = @_;
	return http("GET $uri HTTP/1.0\nHost: $host\n\n");
}

sub logged {
	my ($test, $text) = @_;
	return index($test->read_file('error.log'), $text) >= 0;
}
