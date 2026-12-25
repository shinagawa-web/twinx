#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl rewrite stream stream_ssl stream_return/)
	->has_daemon('openssl');
my $d = $t->testdir();

$t->write_file_expand('nginx.conf', <<'EOF');
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      $ssl_server_name.crt;
    ssl_certificate_key  $ssl_server_name.key;

    server {
        listen         127.0.0.1:8443 ssl;
        ssl_protocols  TLSv1.1;
        return         200 BODY;
    }

    server {
        listen         127.0.0.1:8444 ssl;
        ssl_protocols  TLSv1.2 TLSv1.3;
        return         200 BODY;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate      $ssl_server_name.crt;
    ssl_certificate_key  $ssl_server_name.key;

    server {
        listen         127.0.0.1:8445 ssl;
        ssl_protocols  TLSv1.1;
        return         BODY;
    }

    server {
        listen         127.0.0.1:8446 ssl;
        ssl_protocols  TLSv1.2 TLSv1.3;
        return         BODY;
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

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->run()->plan(8);

for my $version ('tls1_2', 'tls1_3') {
	unlike(get(8443, $version), qr/BODY/, "http, TLSv1.1 only, $version client");
	like(get(8444, $version), qr/BODY/, "http, both versions, $version client");
	unlike(get(8445, $version), qr/BODY/, "stream, TLSv1.1 only, $version client");
	like(get(8446, $version), qr/BODY/, "stream, both versions, $version client");
}

sub get {
	my ($port, $version) = @_;
	my $address = '127.0.0.1:' . port($port);
	return scalar qx{printf 'GET / HTTP/1.0\\r\\n\\r\\n' | timeout 5 openssl s_client -connect $address -servername localhost -ign_eof -$version 2>&1};
}
