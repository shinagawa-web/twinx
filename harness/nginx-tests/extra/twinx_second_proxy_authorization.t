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

my $t = Test::Nginx->new()->has(qw/http http_v2 http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format line '$server_name [$request] [$uri] $status $request_length [$http_x_after]';
    access_log %%TESTDIR%%/line.log line;

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;
        http2        on;

        location / {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  other;
        http2        on;

        location / {
            return 204;
        }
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

$t->plan(12)->run();

my @two = (['proxy-authorization', 'a'], ['proxy-authorization', 'b']);
my $host = ['host', 'other'];
my $after = ['x-after', '1'];
my $authority = [':authority', 'other'];

is(h1($host, $two[0]), 204, 'one');
is(h1($host, @two, $after), 400, 'second');
is(h1(@two, $host), 400, 'second before host');
is(h2($authority, $two[0]), 204, 'one, http2');
is(h2($authority, @two, $after), 400, 'second, http2');
is(h2(@two, $host), 400, 'second before host, http2');
is(h3($authority, $two[0]), 204, 'one, http3');
is(h3($authority, @two), 400, 'second, http3');
is(h3(@two, $host), 400, 'second before host, http3');
is(h1($host, ['Proxy-Authorization', 'c'], $two[1]), 400, 'other case');

$t->stop();

is($t->read_file('line.log'), <<'EOF', 'access log');
other [GET /one HTTP/1.1] [/one] 204 77 [-]
other [GET /one HTTP/1.1] [/one] 400 80 [-]
localhost [GET /one HTTP/1.1] [/one] 400 67 [-]
other [GET /two HTTP/2.0] [/two] 204 80 [-]
other [-] [/two] 400 114 [-]
localhost [-] [/two] 400 97 [-]
other [GET /two HTTP/3.0] [/two] 204 84 [-]
other [GET /two HTTP/3.0] [/two] 400 107 [-]
localhost [GET /two HTTP/3.0] [/two] 400 89 [-]
other [GET /one HTTP/1.1] [/one] 400 80 [-]
EOF

my @lines = map { s/.*\*\d+ //r } grep { /duplicate/ }
	split /\n/, $t->read_file('error.log');
my $said = 'client sent duplicate header line: "proxy-authorization: b", '
	. 'previous value: "proxy-authorization: a" while reading client request';
my $other = 'client: 127.0.0.1, server: other';
my $first = 'client: 127.0.0.1, server: localhost';

is_deeply(\@lines, [
	"$said headers, $other, request: \"GET /one HTTP/1.1\", host: \"other\"",
	"$said headers, $first, request: \"GET /one HTTP/1.1\"",
	"$said headers, $other",
	"$said headers, $first",
	"$said, $other, request: \"GET /two HTTP/3.0\"",
	"$said, $first, request: \"GET /two HTTP/3.0\"",
	($said =~ s/"proxy-authorization: a"/"Proxy-Authorization: c"/r)
		. " headers, $other, request: \"GET /one HTTP/1.1\", host: \"other\"",
], 'error log');

sub h1 {
	my $r = http(join("\x0d\x0a", 'GET /one HTTP/1.1',
		(map { "$_->[0]: $_->[1]" } @_), 'Connection: close', '', ''));
	return $r =~ m!^HTTP/1.1 (\d+)! && $1;
}

sub fields {
	return [[':method', 'GET'], [':scheme', 'http'], [':path', '/two'], @_];
}

sub h2 {
	my $s = Test::Nginx::HTTP2->new();
	my $sid = $s->new_stream({ headers =>
		[ map { { name => $_->[0], value => $_->[1], mode => 2 } } @{ fields(@_) } ] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}

sub h3 {
	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ headers =>
		[ map { { name => $_->[0], value => $_->[1], mode => 4 } } @{ fields(@_) } ] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}
