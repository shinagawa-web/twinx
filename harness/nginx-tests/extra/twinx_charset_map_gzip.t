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

eval { require IO::Uncompress::Gunzip; };
plan(skip_all => "IO::Uncompress::Gunzip not found") if $@;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy charset gzip ssi/);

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

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8081 http2;
        server_name  localhost;

        default_type text/html;
        charset A;
        source_charset B;
        gzip on;

        location / {
        }

        location /up/ {
            proxy_pass http://127.0.0.1:8082/;
            proxy_http_version 1.1;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        default_type text/html;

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
$t->write_file('t.html', $text);
(my $recoded = $text) =~ tr/X/Y/;

$t->try_run('no http2')->plan(17);

like(http_get('/up/t.html'), qr/Content-Length: 100000/i, 'known length');
like(http_get('/up/chunked/t.html'), qr/^(?!.*Content-Length)/is, 'chunked');

for my $case (['/t.html', 'file'], ['/up/t.html', 'upstream'],
	['/up/chunked/t.html', 'upstream chunked'])
{
	my ($uri, $name) = @$case;

	my $r = http(<<EOR);
GET $uri HTTP/1.1
Host: localhost
Connection: close
Accept-Encoding: gzip

EOR

	like($r, qr/^Content-Type: text\/html; charset=A\x0d?$/mi,
		"$name charset");
	like($r, qr/^Content-Encoding: gzip\x0d?$/mi, "$name gzip");
	ok(plain(http_content($r)) eq $recoded, "$name recoded");

	my $s = Test::Nginx::HTTP2->new(port(8081));
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'GET' },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost' },
		{ name => 'accept-encoding', value => 'gzip' }]});
	$s->h2_window(2**20);
	$s->h2_window(2**20, $sid);
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($head) = grep { $_->{type} eq 'HEADERS' } @$frames;

	is($head->{headers}->{'content-encoding'}, 'gzip', "$name h2 gzip");
	ok(plain(join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames) eq $recoded,
		"$name h2 recoded");
}

sub plain {
	my ($body) = @_;

	my $plain = '';
	IO::Uncompress::Gunzip::gunzip(\$body => \$plain)
		if defined $body && length $body;
	return $plain;
}
