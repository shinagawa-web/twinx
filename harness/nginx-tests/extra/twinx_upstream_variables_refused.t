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
	['/c/a?match', 'If-Match: "zz"', 412, 'MISS'],
	['/c/a?since', 'If-Unmodified-Since: Thu, 01 Jan 1970 00:00:01 GMT', 412, 'MISS'],
	['/c/a?range', 'Range: bytes=500-600', 416, 'MISS'],
	['/f/a?forced', 'Range: bytes=500-600', 416, '-'],
	['/e/a?page412', 'If-Match: "zz"', 412, 'MISS'],
	['/e/a?page416', 'Range: bytes=500-600', 416, 'MISS'],
);

my $t = Test::Nginx->new()->has(qw/http proxy cache/)
	->plan(3 * @cases);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=z:1m;
    proxy_cache_valid 200 1h;
    proxy_cache_key $request_uri;

    log_format v '$request_uri $status $upstream_addr $upstream_status '
                 '$upstream_connect_time/$upstream_header_time/$upstream_response_time '
                 '$upstream_bytes_received/$upstream_bytes_sent/$upstream_response_length '
                 '$upstream_cache_status $upstream_http_x_up';
    access_log %%TESTDIR%%/v.log v;

    add_header X-Seen "$upstream_addr $upstream_status $upstream_response_time $upstream_response_length $upstream_http_x_up" always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /c/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache z;
        }

        location /f/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_force_ranges on;
            proxy_set_header Range "";
        }

        location /e/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache z;
            error_page 412 416 /page.html;
        }

        location = /page.html { }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log off;

        location / {
            add_header X-Up yes;
        }
    }
}

EOC

$t->write_file('a', 'BODY');
$t->write_file('page.html', 'PAGE');
$t->run();

my @seen = map { get($_->[0], $_->[1]) } @cases;

$t->stop();

my %log = map { /^(\S+) (.*)$/ ? ($1 => $2) : () }
	split /\n/, $t->read_file('v.log');
my $addr = '127.0.0.1:' . port(8081);

for my $i (0 .. $#cases) {
	my ($uri, undef, $status, $cache) = @{$cases[$i]};

	like($seen[$i], qr/^HTTP\/1.1 $status /, "$uri status");
	my $time = $uri =~ /page/ ? qr/\S+/ : qr/-/;
	like($seen[$i], qr/^X-Seen: \Q$addr\E 200 $time 0 yes\r$/m,
		"$uri variables in a header");
	like($log{$uri} || '',
		qr!^$status \Q$addr\E 200 (?:\d+\.\d+/){2}\d+\.\d+ [1-9]\d*/[1-9]\d*/0 $cache yes$!,
		"$uri variables in the log");
}

sub get {
	my ($uri, $header) = @_;
	return http(<<EOR);
GET $uri HTTP/1.1
Host: localhost
Connection: close
$header

EOR
}
