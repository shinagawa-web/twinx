#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl map rewrite/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $ssl_server_name $absolute {
        default  %%TESTDIR%%/files/localhost;
    }

    map $ssl_server_name $relative {
        default  files/localhost;
    }

    map $ssl_server_name $certificate {
        default  %%TESTDIR%%/files/localhost.crt;
    }

    server {
        listen               127.0.0.1:8443 ssl;
        ssl_certificate      $certificate;
        ssl_certificate_key  files/localhost.key;
        return               200 BODY;
    }

    server {
        listen               127.0.0.1:8444 ssl;
        ssl_certificate      $absolute.crt;
        ssl_certificate_key  $absolute.key;
        return               200 BODY;
    }

    server {
        listen               127.0.0.1:8445 ssl;
        ssl_certificate      $relative.crt;
        ssl_certificate_key  $relative.key;
        return               200 BODY;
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
mkdir "$d/files";

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/files/localhost.crt -keyout $d/files/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->run()->plan(3);

like(get(8443), qr/BODY/, 'absolute certificate');
like(get(8444), qr/BODY/, 'absolute certificate and key');
like(get(8445), qr/BODY/, 'relative certificate and key');

sub get {
	my ($port) = @_;
	my $address = '127.0.0.1:' . port($port);
	return scalar qx{printf 'GET / HTTP/1.0\\r\\n\\r\\n' | timeout 5 openssl s_client -connect $address -servername localhost -ign_eof 2>&1};
}
