#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl')->plan(3);

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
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
	. "-out $d/cert.pem -keyout $d/cert.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->write_file_expand('nginx.conf', <<"EOF");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        ssl_certificate      cert.pem;
        ssl_certificate_key  cert.key;
        ssl_protocols        TLSv1.2;
        return 200 "cipher:\$ssl_cipher";
    }
}
EOF

$t->run();

like(get('ECDHE-RSA-AES128-GCM-SHA256'), qr/cipher:ECDHE-RSA-AES128-GCM-SHA256$/,
	'ECDHE AEAD client served');

for my $cipher ('ECDHE-RSA-AES128-SHA256', 'AES128-GCM-SHA256') {
	if ($twinx) {
		like(get($cipher), qr/^connect failed/, "client offering only $cipher refused");
	} else {
		like(get($cipher), qr/cipher:\Q$cipher\E$/, "client offering only $cipher served");
	}
}

sub get {
	my ($cipher) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port(8443),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => 'TLSv1_2',
		SSL_cipher_list => $cipher,
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http_get('/', socket => $s);
}
