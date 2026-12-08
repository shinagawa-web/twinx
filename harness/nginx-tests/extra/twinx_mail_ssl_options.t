#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/mail mail_ssl imap/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/mail/auth;
    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    server {
        listen     127.0.0.1:8993 ssl;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8994 ssl;
        protocol   imap;
        ssl_ecdh_curve  prime256v1;
    }

    server {
        listen     127.0.0.1:8995 ssl;
        protocol   imap;
        ssl_dhparam  dh.pem;
    }

    server {
        listen     127.0.0.1:8996 ssl;
        protocol   imap;
        ssl_session_ticket_key  ticket.key;
    }

    server {
        listen     127.0.0.1:8997 ssl;
        protocol   imap;
        ssl_session_ticket_key  ticket.key;
    }

    server {
        listen     127.0.0.1:8998 ssl;
        protocol   imap;
    }

    server {
        listen     127.0.0.1:8999 ssl;
        protocol   imap;
        ssl_verify_client       on;
        ssl_client_certificate  root.crt;
    }

    server {
        listen     127.0.0.1:9000 ssl;
        protocol   imap;
        ssl_verify_client       on;
        ssl_client_certificate  root.crt;
        ssl_verify_depth        2;
    }

    server {
        listen     127.0.0.1:9001 ssl;
        protocol   imap;
        ssl_verify_client       on;
        ssl_client_certificate  root.crt;
        ssl_crl                 root.crl;
    }

    server {
        listen     127.0.0.1:9002 ssl;
        protocol   imap;
        ssl_certificate_compression  on;
    }

    server {
        listen     127.0.0.1:9003 ssl;
        protocol   imap;
        proxy      off;
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
[ req_distinguished_name ]
[ v3_ca ]
basicConstraints = critical,CA:TRUE
EOF

$t->write_file('ca.conf', <<EOF);
[ ca ]
default_ca = myca

[ myca ]
new_certs_dir = $d
database = $d/certindex
default_md = sha256
policy = myca_policy
serial = $d/certserial
default_days = 3
default_crl_days = 3
x509_extensions = myca_extensions

[ myca_policy ]
commonName = supplied

[ myca_extensions ]
basicConstraints = critical,CA:TRUE
EOF

$t->write_file('certserial', '1000');
$t->write_file('certindex', '');

sub run_openssl {
	my ($cmd) = @_;
	system("openssl $cmd >>$d/openssl.out 2>&1") == 0
		or die "Can't run openssl $cmd: $!\n";
}

foreach my $name ('localhost', 'root') {
	run_openssl("req -x509 -new -config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key");
}

foreach my $name ('int', 'good', 'rev') {
	run_openssl("req -new -config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.csr -keyout $d/$name.key");
	run_openssl("ca -batch -config $d/ca.conf -keyfile $d/root.key "
		. "-cert $d/root.crt -subj /CN=$name/ -in $d/$name.csr "
		. "-out $d/$name.crt");
}

run_openssl("req -new -config $d/openssl.conf -subj /CN=deep/ "
	. "-out $d/deep.csr -keyout $d/deep.key");
run_openssl("x509 -req -in $d/deep.csr -CA $d/int.crt -CAkey $d/int.key "
	. "-set_serial 2000 -days 3 -out $d/deep.crt");

run_openssl("ca -config $d/ca.conf -keyfile $d/root.key -cert $d/root.crt "
	. "-revoke $d/rev.crt");
run_openssl("ca -gencrl -config $d/ca.conf -keyfile $d/root.key "
	. "-cert $d/root.crt -out $d/root.crl");

run_openssl("genpkey -genparam -algorithm DH -pkeyopt group:ffdhe2048 "
	. "-out $d/dh.pem");
run_openssl("rand -out $d/ticket.key 80");

$t->run()->plan(20);

sub client {
	my ($port, $opts) = @_;
	my $p = port($port);
	return `sleep 1 | openssl s_client -connect 127.0.0.1:$p $opts 2>&1`;
}

sub greets {
	my ($port, $opts) = @_;
	return client($port, $opts) =~ /^\* OK/m ? 1 : 0;
}

is(greets(8993, '-tls1_3 -groups X25519'), 1,
	'ssl_ecdh_curve default: X25519 accepted');
is(greets(8994, '-tls1_3 -groups X25519'), 0,
	'ssl_ecdh_curve prime256v1: X25519 refused');
is(greets(8994, '-tls1_3 -groups P-256'), 1,
	'ssl_ecdh_curve prime256v1: P-256 accepted');

my $dhe = '-tls1_2 -cipher DHE-RSA-AES128-GCM-SHA256';
is(greets(8993, $dhe), 0, 'ssl_dhparam unset: no DHE');
is(greets(8995, $dhe), 1, 'ssl_dhparam: DHE accepted');

sub resumed {
	my ($from, $to) = @_;
	unlink "$d/sess";
	client($from, "-tls1_2 -sess_out $d/sess");
	return client($to, "-tls1_2 -sess_in $d/sess") =~ /^Reused/m ? 1 : 0;
}

is(resumed(8996, 8997), 1,
	'ssl_session_ticket_key: ticket from a server sharing the key resumed');
is(resumed(8993, 8998), 0,
	'no ssl_session_ticket_key: ticket from another server not resumed');
is(resumed(8998, 8998), 1, 'no ssl_session_ticket_key: same server resumed');

my $good = "-cert $d/good.crt -key $d/good.key";
my $rev = "-cert $d/rev.crt -key $d/rev.key";
my $deep = "-cert $d/deep.crt -key $d/deep.key -cert_chain $d/int.crt";

is(greets(8999, $good), 1, 'ssl_verify_depth default: direct client');
is(greets(8999, $deep), 0,
	'ssl_verify_depth default: client behind an intermediate refused');
is(greets(9000, $deep), 1,
	'ssl_verify_depth 2: client behind an intermediate accepted');
is(greets(8999, ''), 0, 'ssl_verify_client on: no certificate refused');

is(greets(8999, $rev), 1, 'no ssl_crl: revoked client accepted');
is(greets(9001, $rev), 0, 'ssl_crl: revoked client refused');
is(greets(9001, $good), 1, 'ssl_crl: other client accepted');

my $on = client(9002, '-tls1_3 -msg');
is($on =~ /^\* OK/m ? 1 : 0, 1, 'ssl_certificate_compression on: greets');
my $off = client(8993, '-tls1_3 -msg');
is($off =~ /CompressedCertificate/ ? 1 : 0, 0,
	'ssl_certificate_compression off: certificate not compressed');

is(greets(9003, ''), 1,
	'proxy off: nginx sets it but never reads it, server greets');
is(greets(8993, ''), 1, 'proxy default: server greets');

$t->stop();

is($t->read_file('error.log') =~ /\[emerg\]|\[alert\]/ ? 1 : 0, 0,
	'no emerg or alert');
