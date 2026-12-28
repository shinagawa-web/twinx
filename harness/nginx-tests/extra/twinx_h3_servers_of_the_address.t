#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    add_header X-Server $server_name;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% ssl;
        server_name  a;

        ssl_certificate a.crt;
        ssl_certificate_key a.key;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic default_server;
        server_name  b;

        ssl_certificate b.crt;
        ssl_certificate_key b.key;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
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

$t->plan(6)->run();

is(get('a', 'a'), 'b b', 'server of tcp');
is(get('b', 'b'), 'b b', 'default server');
is(get('c', 'c'), 'c c', 'server of quic');
is(get('d', 'd'), 'd d', 'server of both');
is(get('unknown', 'unknown'), 'b b', 'unknown name');
is(get('c', 'a'), 'c b', 'host of tcp');

sub get {
	my ($sni, $host) = @_;
	my $s = Test::Nginx::HTTP3->new(8980, sni => $sni);
	my ($cn) = $s->{tlsm}{cert} =~ /\x55\x04\x03..([a-d])/s;
	my $sid = $s->new_stream({ headers => [
		map { { name => $_->[0], value => $_->[1], mode => 4 } }
		[':method', 'GET'], [':scheme', 'https'], [':path', '/'],
		[':authority', $host]] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return join ' ', map { $_ // 'none' } $cn, $headers->{headers}{'x-server'};
}
