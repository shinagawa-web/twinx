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

    ssl_certificate a.crt;
    ssl_certificate_key a.key;

    add_header X-Cipher $ssl_cipher;
    add_header X-Server $server_name;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  a;

        ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  a;

        ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  a;

        ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8983_UDP%% quic;
        server_name  a;

        ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8984_UDP%% quic;
        server_name  a;

        return       200;
    }

    server {
        listen       127.0.0.1:%%PORT_8984_UDP%% quic;
        server_name  b;

        ssl_certificate b.crt;
        ssl_certificate_key b.key;
        ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;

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

foreach my $name ('a', 'b') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

my ($aes128, $aes256, $chacha) = ("\x13\x01", "\x13\x02", "\x13\x03");

$t->plan(13)->run();

is(get(8980, 'a', $aes256), 'a a TLS_AES_256_GCM_SHA384', 'aes 256');
is(get(8980, 'a', $aes128 . $aes256), 'a a TLS_AES_256_GCM_SHA384',
	'aes 256, client prefers aes 128');
is(get(8980, 'a', $aes128), 'none', 'aes 256, client without it');
is(get(8981, 'a', $chacha), 'a a TLS_CHACHA20_POLY1305_SHA256', 'chacha20');
is(get(8981, 'a', $aes128), 'none', 'chacha20, client without it');
is(get(8982, 'a', $aes256), 'a a TLS_AES_256_GCM_SHA384',
	'aes 256 and aes 128');
is(get(8982, 'a', $aes128), 'a a TLS_AES_128_GCM_SHA256',
	'aes 256 and aes 128, client with aes 128');
is(get(8983, 'a', $aes128 . $aes256 . $chacha),
	'a a TLS_AES_256_GCM_SHA384', 'order of the client');

is(get(8984, 'a', $aes128), 'a a TLS_AES_128_GCM_SHA256', 'not set');
is(get(8984, 'a', $aes256), 'a a TLS_AES_256_GCM_SHA384', 'not set, aes 256');
is(get(8984, 'b', $aes256), 'b b TLS_AES_256_GCM_SHA384', 'not default server');
is(get(8984, 'b', $aes128 . $aes256), 'b b TLS_AES_256_GCM_SHA384',
	'not default server, client prefers aes 128');
is(get(8984, 'b', $aes128), 'none', 'not default server, client without it');

sub get {
	my ($port, $sni, $ciphers) = @_;
	my $s = eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(5);
		my $s = Test::Nginx::HTTP3->new($port, sni => $sni,
			ciphers => $ciphers);
		alarm(0);
		$s;
	};
	alarm(0);
	return 'none' unless $s && $s->{tlsm}{cert};
	my ($cn) = $s->{tlsm}{cert} =~ /\x55\x04\x03..([ab])/s;
	my $sid = $s->new_stream({ headers => [
		map { { name => $_->[0], value => $_->[1], mode => 4 } }
		[':method', 'GET'], [':scheme', 'https'], [':path', '/'],
		[':authority', $sni]] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return join ' ', map { $_ // 'none' } $cn,
		@{$headers->{headers}}{'x-server', 'x-cipher'};
}

###############################################################################
