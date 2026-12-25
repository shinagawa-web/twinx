#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Compress::Gzip; };
plan(skip_all => "IO::Compress::Gzip not found") if $@;

my $t = Test::Nginx->new()
	->has(qw/http http_v2 proxy cache charset gunzip gzip_static ssi/);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    charset_map B A {
        58 59;
    }

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        default_type text/html;
        charset A;
        source_charset B;
        gunzip on;

        location /static/ {
            alias %%TESTDIR%%/;
            gzip_static always;
        }

        location /up/ {
            proxy_pass http://127.0.0.1:8082/;
            proxy_http_version 1.1;
        }

        location /cache/ {
            proxy_pass http://127.0.0.1:8082/;
            proxy_cache one;
            proxy_cache_valid 200 1h;
            add_header X-Cache $upstream_cache_status;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        default_type text/html;
        add_header Content-Encoding gzip;

        location /chunked/ {
            alias %%TESTDIR%%/;
            ssi on;
        }
    }
}

EOC

my ($x, $text) = (1, '');
for (1 .. 100000) {
	$x = ($x * 1103515245 + 12345) % 2**31;
	$text .= chr(65 + ($x >> 16) % 26);
}
my %plain = (small => substr($text, 0, 1000), big => $text);
for my $name (keys %plain) {
	IO::Compress::Gzip::gzip(\$plain{$name} => \my $gz);
	$t->write_file("$name.html", $gz);
	$t->write_file("$name.html.gz", $gz);
	$plain{$name} =~ tr/X/Y/;
}

$t->try_run('no http2')->plan(36);

for my $name ('small', 'big') {
	http_get("/cache/$name.html");
	like(http_get("/cache/$name.html"), qr/X-Cache: HIT/, "$name cached");
	like(http_get("/up/chunked/$name.html"), qr/^(?!.*Content-Length)/is,
		"$name chunked");

	for my $where ('up', 'up/chunked', 'cache', 'static') {
		my $uri = "/$where/$name.html";

		my $r = http(<<EOR);
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOR

		like($r, qr/^Content-Type: text\/html; charset=A\x0d?$/mi,
			"$uri charset");
		unlike($r, qr/^Content-Encoding/mi, "$uri no encoding");
		ok(http_content($r) eq $plain{$name}, "$uri recoded");

		my $s = Test::Nginx::HTTP2->new(port(8081));
		my $sid = $s->new_stream({ path => $uri });
		$s->h2_window(2**20);
		$s->h2_window(2**20, $sid);
		my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
		ok(join('', map { $_->{data} }
			grep { $_->{type} eq 'DATA' } @$frames)
			eq $plain{$name}, "$uri h2 recoded");
	}
}
