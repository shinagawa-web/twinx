#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# The TLS 1.2 suite ssl_ciphers leaves to a client: exclusions, "+" and
# "@STRENGTH" ordering, seen in $ssl_cipher.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl')->plan(5);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.2;

    server {
        listen       127.0.0.1:8443 ssl;
        ssl_ciphers HIGH:!aNULL:!MD5:!ECDHE-RSA-AES128-GCM-SHA256;
        return 200 "cipher:$ssl_cipher";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;
        ssl_prefer_server_ciphers on;
        return 200 "cipher:$ssl_cipher";
    }

    server {
        listen       127.0.0.1:8445 ssl;
        ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:@STRENGTH;
        ssl_prefer_server_ciphers on;
        return 200 "cipher:$ssl_cipher";
    }

    server {
        listen       127.0.0.1:8446 ssl;
        ssl_ciphers aRSA:+AES256;
        ssl_prefer_server_ciphers on;
        return 200 "cipher:$ssl_cipher";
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
	or die "Can't create certificate for localhost: $!\n";

$t->run();

###############################################################################

my $both = 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384';
my $reverse = 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256';

like(cipher(8443, $both), qr/cipher:ECDHE-RSA-AES256-GCM-SHA384$/,
	'excluded suite not offered');
like(cipher(8444, $reverse), qr/cipher:ECDHE-RSA-AES128-GCM-SHA256$/,
	'server order');
like(cipher(8445, $both), qr/cipher:ECDHE-RSA-AES256-GCM-SHA384$/,
	'server order by strength');
like(cipher(8446, $reverse), qr/cipher:ECDHE-RSA-AES128-GCM-SHA256$/,
	'suite moved to the end');
like(cipher(8446, 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305'),
	qr/cipher:ECDHE-RSA-CHACHA20-POLY1305$/, 'suite moved after chacha20');

###############################################################################

sub cipher {
	my ($port, $ciphers) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => 'TLSv1_2',
		SSL_cipher_list => $ciphers,
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http_get('/', socket => $s);
}

###############################################################################
