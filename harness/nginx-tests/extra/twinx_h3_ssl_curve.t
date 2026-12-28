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

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has(qw/socket_ssl/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.3;

    server {
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location /curve {
            return 200 "curve:$ssl_curve:";
        }

        location /curves {
            return 200 "curves:$ssl_curves:";
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->plan(4)->run();

like(https('/curve'), qr/curve:X25519:/, 'curve over https');
like(https('/curves'), qr/curves:X25519:/, 'curves over https');
is(h3('/curve'), 'curve:X25519:', 'curve over http3');
is(h3('/curves'), 'curves:X25519:', 'curves over http3');

sub https {
	my ($uri) = @_;
	return http_get($uri, SSL => 1, SSL_ecdh_curve => 'X25519') // '';
}

sub h3 {
	my ($uri) = @_;
	my $s = Test::Nginx::HTTP3->new() or return;
	my $sid = $s->new_stream({ path => $uri });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	return join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @$frames;
}
