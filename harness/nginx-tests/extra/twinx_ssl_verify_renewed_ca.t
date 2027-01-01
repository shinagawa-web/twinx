#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate end.crt;
    ssl_certificate_key end.key;
    error_page 495 =200 @refused;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_client_certificate old-new.crt;
        ssl_verify_client optional;

        location / { return 200 "verify:$ssl_client_verify"; }
        location @refused { return 200 "verify:$ssl_client_verify"; }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_client_certificate new-old.crt;
        ssl_verify_client optional;

        location / { return 200 "verify:$ssl_client_verify"; }
        location @refused { return 200 "verify:$ssl_client_verify"; }
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_client_certificate old.crt;
        ssl_verify_client optional;

        location / { return 200 "verify:$ssl_client_verify"; }
        location @refused { return 200 "verify:$ssl_client_verify"; }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_ssl_verify on;
        proxy_ssl_session_reuse off;
        proxy_ssl_name end;

        location /old-new {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_trusted_certificate old-new.crt;
        }

        location /new-old {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_trusted_certificate new-old.crt;
        }

        location /old {
            proxy_pass https://127.0.0.1:8443/;
            proxy_ssl_trusted_certificate old.crt;
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('ca.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
[ ca ]
default_ca = myca
[ myca ]
new_certs_dir = $d
database = $d/certindex
default_md = sha256
policy = myca_policy
serial = $d/certserial
x509_extensions = myca_extensions
unique_subject = no
[ myca_policy ]
commonName = supplied
[ myca_extensions ]
basicConstraints = critical,CA:TRUE
subjectKeyIdentifier = hash
EOF

$t->write_file('end.ext', <<EOF);
basicConstraints = CA:FALSE
authorityKeyIdentifier = keyid
EOF

$t->write_file('certserial', '1000');
$t->write_file('certindex', '');

foreach my $name ('ca', 'end') {
	openssl("req -new -config $d/ca.conf -subj /CN=$name/ "
		. "-out $d/$name.csr -keyout $d/$name.key");
}

foreach my $cert (['old', '20200101000000Z', '20211231000000Z'],
	['new', '20220101000000Z', '20491231000000Z'])
{
	my ($name, $from, $to) = @$cert;
	openssl("ca -batch -notext -selfsign -config $d/ca.conf "
		. "-startdate $from -enddate $to -keyfile $d/ca.key "
		. "-in $d/ca.csr -out $d/$name.crt");
}

openssl("x509 -req -days 2 -in $d/end.csr -CA $d/new.crt -CAkey $d/ca.key "
	. "-set_serial 1 -extfile $d/end.ext -out $d/end.crt");

my ($old, $new) = map { $t->read_file("$_.crt") } 'old', 'new';
$t->write_file('old-new.crt', $old . $new);
$t->write_file('new-old.crt', $new . $old);

$t->run()->plan(6);

like(get(8443), qr/verify:SUCCESS$/, 'client, expired first');
like(get(8444), qr/verify:SUCCESS$/, 'client, expired last');
like(get(8445), qr/verify:FAILED:certificate has expired$/,
	'client, only expired');

like(http_get('/old-new'), qr/ 200 /, 'upstream, expired first');
like(http_get('/new-old'), qr/ 200 /, 'upstream, expired last');
like(http_get('/old'), qr/ 502 /, 'upstream, only expired');

sub openssl {
	my ($args) = @_;
	system("openssl $args >>$d/openssl.out 2>&1") == 0
		or die "Can't run openssl $args: $!\n";
}

sub get {
	my ($port) = @_;
	return http_get('/', PeerAddr => '127.0.0.1:' . port($port), SSL => 1,
		SSL_cert_file => "$d/end.crt", SSL_key_file => "$d/end.key") // '';
}

###############################################################################
