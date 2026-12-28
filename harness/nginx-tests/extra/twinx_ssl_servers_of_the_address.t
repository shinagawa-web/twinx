#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2 http_v3 socket_ssl_alpn/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    http2 on;
    add_header X-Server $server_name;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic default_server;
        server_name  a;

        ssl_certificate a.crt;
        ssl_certificate_key a.key;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% ssl;
        server_name  b;

        ssl_certificate b.crt;
        ssl_certificate_key b.key;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% ssl;
        server_name  c;

        ssl_certificate c.crt;
        ssl_certificate_key c.key;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  d;

        ssl_certificate d.crt;
        ssl_certificate_key d.key;

        return       200;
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

foreach my $name ('a' .. 'd') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

port(8980, socket => 1)->close();

$t->plan(10)->run();

is(get('a'), 'b b', 'server of quic');
is(get('b'), 'b b', 'first server');
is(get('c'), 'c c', 'server of tcp');
is(get('d'), 'd d', 'server of both');
is(get('unknown'), 'b b', 'unknown name');

is(get2('a'), 'b b', 'http2 - server of quic');
is(get2('b'), 'b b', 'http2 - first server');
is(get2('c'), 'c c', 'http2 - server of tcp');
is(get2('d'), 'd d', 'http2 - server of both');
is(get2('unknown'), 'b b', 'http2 - unknown name');

sub connected {
	my ($name, $alpn) = @_;
	return http('', start => 1, PeerAddr => '127.0.0.1:' . port(8980),
		SSL => 1, SSL_hostname => $name,
		SSL_alpn_protocols => [$alpn]);
}

sub get {
	my ($name) = @_;
	my $s = connected($name, 'http/1.1') or return 'no connection';
	my $cn = $s->peer_certificate('commonName');
	my $r = http("GET / HTTP/1.1\r\nHost: $name\r\n"
		. "Connection: close\r\n\r\n", socket => $s) // '';
	my ($server) = $r =~ /^X-Server: (\w+)/m;
	return join ' ', $cn, $server // 'none';
}

sub get2 {
	my ($name) = @_;
	my $socket = connected($name, 'h2') or return 'no connection';
	my $cn = $socket->peer_certificate('commonName');
	my $s = Test::Nginx::HTTP2->new(undef, socket => $socket);
	my $sid = $s->new_stream({ host => $name });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return join ' ', $cn, $headers->{headers}{'x-server'} // 'none';
}
