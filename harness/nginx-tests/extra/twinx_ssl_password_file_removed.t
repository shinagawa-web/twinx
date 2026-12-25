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
	->has(qw/http http_ssl http_v2 proxy grpc uwsgi rewrite/)
	->has(qw/stream stream_ssl stream_return stream_map/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $server_port $cert {
        default  localhost;
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate      $cert.crt;
        ssl_certificate_key  $cert.key;
        ssl_password_file    password;

        return 200 "http server";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        http2        on;
        server_name  localhost;

        ssl_certificate         localhost.crt;
        ssl_certificate_key     plain.key;
        ssl_verify_client       optional_no_ca;

        add_header X-Client "<$ssl_client_s_dn>" always;
        return 204;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate         localhost.crt;
        ssl_certificate_key     plain.key;
        ssl_verify_client       optional_no_ca;

        return 200 "<$ssl_client_s_dn>";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /proxy {
            proxy_pass https://127.0.0.1:8445;
            proxy_ssl_certificate $cert.crt;
            proxy_ssl_certificate_key $cert.key;
            proxy_ssl_password_file password;
        }

        location /grpc {
            grpc_pass grpcs://127.0.0.1:8444;
            grpc_ssl_certificate $cert.crt;
            grpc_ssl_certificate_key $cert.key;
            grpc_ssl_password_file password;
        }

        location /uwsgi {
            uwsgi_pass suwsgi://127.0.0.1:8081;
            uwsgi_ssl_certificate $cert.crt;
            uwsgi_ssl_certificate_key $cert.key;
            uwsgi_ssl_password_file password;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $server_port $cert {
        default  localhost;
    }

    server {
        listen  127.0.0.1:8446 ssl;

        ssl_certificate      $cert.crt;
        ssl_certificate_key  $cert.key;
        ssl_password_file    password;

        return  "stream server";
    }

    server {
        listen  127.0.0.1:8081 ssl;

        ssl_certificate      localhost.crt;
        ssl_certificate_key  plain.key;
        ssl_verify_client    optional_no_ca;

        return  "HTTP/1.0 200 OK\n\n<$ssl_client_s_dn>";
    }

    server {
        listen  127.0.0.1:8082;

        proxy_pass  127.0.0.1:8081;
        proxy_ssl   on;

        proxy_ssl_certificate      $cert.crt;
        proxy_ssl_certificate_key  $cert.key;
        proxy_ssl_password_file    password;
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
	. "-out $d/localhost.crt -keyout $d/plain.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";
system("openssl pkcs8 -topk8 -in $d/plain.key -out $d/localhost.key "
	. "-passout pass:secret >>$d/openssl.out 2>&1") == 0
	or die "Can't encrypt the key: $!\n";

$t->write_file('password', "wrong\nsecret\n");

$t->run()->plan(7);

unlink "$d/password" or die "Can't remove the password file: $!\n";

like(http_get('/', SSL => 1, PeerAddr => '127.0.0.1:' . port(8443)),
	qr/http server/, 'ssl');
like(http_get('/proxy'), qr/<CN=localhost>/, 'proxy_ssl');
like(http_get('/grpc'), qr/<CN=localhost>/, 'grpc_ssl');
like(http_get('/uwsgi'), qr/<CN=localhost>/, 'uwsgi_ssl');
like(http_get('/', SSL => 1, PeerAddr => '127.0.0.1:' . port(8446)),
	qr/stream server/, 'stream ssl');
like(http_get('/', PeerAddr => '127.0.0.1:' . port(8082)),
	qr/<CN=localhost>/, 'stream proxy_ssl');

$t->stop();

unlike($t->read_file('error.log'), qr/secret/, 'password not in the log');
