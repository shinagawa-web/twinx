#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: grpc TLS to the server of
# #754 (group B of #724, plan #736). Each row of the table below is one
# location that passes to a gRPC backend over TLS (grpcs://), with
# grpc_ssl_ciphers set or left at its default. The backend is a server of the
# same configuration that speaks HTTP/2 over TLS 1.2, takes two suites, and
# answers with the suite the handshake chose ($ssl_cipher). The same file runs
# on nginx and on twinx, and each response must be what nginx gives: the
# status and the body.
# The other names of #754 (grpc_ssl_certificate_cache, grpc_ssl_crl,
# grpc_ssl_protocols, grpc_ssl_server_name, grpc_ssl_session_reuse,
# grpc_ssl_verify_depth) twinx already accepts, so this file does not test
# them.
# Checked against nginx 1.30.6.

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

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2 grpc/)
	->has_daemon('openssl');

# each row: the directive, what its location sets besides grpc_pass, the
# status and the body (undef: not compared); the location is /<n>/ for the
# row's index n

my @rows = (
	[ 'grpc_ssl_ciphers (defaults)', '', 200, undef ],
	[ 'grpc_ssl_ciphers aes128',
		'grpc_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;',
		200, 'cipher:ECDHE-RSA-AES128-GCM-SHA256' ],
	[ 'grpc_ssl_ciphers aes256',
		'grpc_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;',
		200, 'cipher:ECDHE-RSA-AES256-GCM-SHA384' ],
	[ 'grpc_ssl_ciphers client order',
		'grpc_ssl_ciphers '
		. 'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;',
		200, 'cipher:ECDHE-RSA-AES128-GCM-SHA256' ],
	[ 'grpc_ssl_ciphers no common suite',
		'grpc_ssl_ciphers ECDHE-RSA-CHACHA20-POLY1305;', 502, undef ],
);

my $locations = '';
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ {\n"
		. "            grpc_pass grpcs://127.0.0.1:8081;\n"
		. ($rows[$n][1] ? "            $rows[$n][1]\n" : '')
		. "        }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8081 ssl;
        server_name  localhost;
        http2        on;

        ssl_certificate      localhost.crt;
        ssl_certificate_key  localhost.key;
        ssl_protocols        TLSv1.2;
        ssl_ciphers          ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256;

        location / {
            return 200 "cipher:\$ssl_cipher";
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        # the locations share one server address, and so the session the
        # first handshake saved; each row needs a full handshake of its own
        grpc_ssl_session_reuse off;

$locations    }
}

END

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

$t->run()->plan(@rows + grep { defined $_->[3] } @rows);

###############################################################################

for my $n (0 .. $#rows) {
	my ($name, undef, $status, $body) = @{$rows[$n]};

	my $r = http_get("/$n/");

	like($r, qr!^HTTP/1\.1 $status !, "$name status");

	next unless defined $body;

	my ($content) = ($r // '') =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	is($content, $body, "$name body");
}

###############################################################################
