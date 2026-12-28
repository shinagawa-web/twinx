#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2 http_v3 rewrite cryptx/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    log_format line '$server_name [$request] [$uri] $status';
    access_log %%TESTDIR%%/line.log line;
    error_log %%TESTDIR%%/many.log info;

    http2 on;
    max_headers 3;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  same;

        error_page 494 /e;

        location / { return 200 ok; }
        location = /e { return 200 page494; }
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  other;

        error_page 494 =200 /e;
        error_page 400 /bad;

        location / { return 200 ok; }
        location = /e { return 200 page494; }
        location = /bad { return 200 page400; }
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  none;

        location / { return 200 ok; }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->plan(14)->run();

my $large = '400 Request Header Or Cookie Too Large';

is(h1('same', 1), '200 ok', 'as many as allowed');
is(h1('same', 2), '400 page494', 'page');
is(h1('other', 2), '200 page494', 'page with a status');
is(h1('none', 2), $large, 'no page');

is(h2('same', 2), '200 ok', 'http2 as many as allowed');
is(h2('same', 4), '400 page494', 'http2 page');
is(h2('other', 4), '200 page494', 'http2 page with a status');
is(h2('none', 4), $large, 'http2 no page');

is(h3('same', 2), '200 ok', 'http3 as many as allowed');
is(h3('same', 4), '400 page494', 'http3 page');
is(h3('other', 4), '200 page494', 'http3 page with a status');
is(h3('none', 4), $large, 'http3 no page');

$t->stop();

is($t->read_file('line.log'), <<'EOF', 'access log');
same [GET /a HTTP/1.1] [/a] 200
same [GET /a HTTP/1.1] [/e] 400
other [GET /a HTTP/1.1] [/e] 200
none [GET /a HTTP/1.1] [/a] 400
same [GET /a HTTP/2.0] [/a] 200
same [-] [/e] 400
other [-] [/e] 200
none [-] [/a] 400
same [GET /a HTTP/3.0] [/a] 200
same [GET /a HTTP/3.0] [/e] 400
other [GET /a HTTP/3.0] [/e] 200
none [GET /a HTTP/3.0] [/a] 400
EOF

my @lines = map { s/.*\*\d+ //r } grep { /too many/ }
	split /\n/, $t->read_file('many.log');

my $said = 'client sent too many header lines while reading client request';
my @servers = qw/same other none/;

is_deeply(\@lines, [
	(map { "$said headers, client: 127.0.0.1, server: $_, "
		. "request: \"GET /a HTTP/1.1\", host: \"$_\"" } @servers),
	(map { "$said headers, client: 127.0.0.1, server: $_" } @servers),
	(map { "$said, client: 127.0.0.1, server: $_, "
		. "request: \"GET /a HTTP/3.0\"" } @servers),
], 'error log');

sub h1 {
	my ($host, $n) = @_;
	my $r = http(join("\x0d\x0a", 'GET /a HTTP/1.1', "Host: $host",
		(map { "X-$_: 1" } 1 .. $n), 'Connection: close', '', ''));
	my ($status, $body) = $r =~ m!^HTTP/1.1 (\d+).*?\x0d\x0a\x0d\x0a(.*)!s;
	return "$status " . title($body);
}

sub h2 {
	my $s = Test::Nginx::HTTP2->new();
	return stream($s, 2, @_);
}

sub h3 {
	my $s = Test::Nginx::HTTP3->new();
	return stream($s, 4, @_);
}

sub stream {
	my ($s, $mode, $host, $n) = @_;
	my $sid = $s->new_stream({ headers => [
		map { { name => $_->[0], value => $_->[1], mode => $mode } }
			[':method', 'GET'], [':scheme', 'http'], [':path', '/a'],
			[':authority', $host], map { ["x-$_", '1'] } 1 .. $n ] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($h) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
	return ($h ? $h->{headers}{':status'} : 'none') . ' ' . title($body);
}

sub title {
	my ($body) = @_;
	return $body =~ m!<center>(Request.*?)</center>! ? $1 : $body;
}
