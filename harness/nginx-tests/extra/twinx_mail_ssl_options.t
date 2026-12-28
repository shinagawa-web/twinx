#!/usr/bin/perl

use warnings;
use strict;

use IO::Handle;
use IO::Select;
use IPC::Open3;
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
        listen     127.0.0.1:8989 ssl;
        protocol   imap;
        ssl_verify_client       on;
        ssl_client_certificate  root.crt;
        ssl_verify_depth        0;
    }

    server {
        listen     127.0.0.1:8990 ssl;
        protocol   imap;
        ssl_verify_client       on;
        ssl_client_certificate  root.crt;
        ssl_crl                 root.crl;
    }

    server {
        listen     127.0.0.1:8991 ssl;
        protocol   imap;
        ssl_certificate_compression  on;
    }

    server {
        listen     127.0.0.1:8992 ssl;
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

$t->run()->plan(21);

my $ok = qr/\* OK IMAP4 ready/;

sub client {
	my ($port, $opts) = @_;
	my $p = port($port);
	my $limit = 30;

	my $pid = open3(my $in, my $out, undef, 'openssl', 's_client',
		'-connect', "127.0.0.1:$p", split(' ', $opts));

	my $select = IO::Select->new($out);
	my $deadline = time() + $limit;
	my $output = '';

	while (1) {
		my $left = $deadline - time();
		if ($left <= 0 || !$select->can_read($left)) {
			kill 'KILL', $pid;
			waitpid($pid, 0);
			die "s_client $opts on port $port did not end in $limit s\n";
		}
		last unless sysread($out, $output, 4096, length $output);
		close $in if $in->opened() && $output =~ $ok;
	}

	waitpid($pid, 0);
	return $output;
}

like(client(8993, '-tls1_3 -groups X25519'), $ok,
	'ssl_ecdh_curve default: X25519 accepted');
unlike(client(8994, '-tls1_3 -groups X25519'), $ok,
	'ssl_ecdh_curve prime256v1: X25519 refused');
like(client(8994, '-tls1_3 -groups P-256'), $ok,
	'ssl_ecdh_curve prime256v1: P-256 accepted');

my $dhe = '-tls1_2 -cipher DHE-RSA-AES128-GCM-SHA256';
unlike(client(8993, $dhe), $ok, 'ssl_dhparam unset: no DHE');
like(client(8995, '-tls1_2'), $ok, 'ssl_dhparam: non-DHE client accepted');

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

like(client(8999, $good), $ok, 'ssl_verify_depth default: direct client');
like(client(8999, $deep), $ok,
	'ssl_verify_depth default: client behind an intermediate accepted');
unlike(client(8989, $deep), $ok,
	'ssl_verify_depth 0: client behind an intermediate refused');
like(client(8989, $good), $ok, 'ssl_verify_depth 0: direct client accepted');
unlike(client(8999, ''), $ok, 'ssl_verify_client on: no certificate refused');

like(client(8999, $rev), $ok, 'no ssl_crl: revoked client accepted');
unlike(client(8990, $rev), $ok, 'ssl_crl: revoked client refused');
like(client(8990, $good), $ok, 'ssl_crl: other client accepted');

my $compressed = client(8991, '-tls1_3 -msg');
like($compressed, $ok, 'ssl_certificate_compression on: greets');
like($compressed, qr/^<<< .*, CompressedCertificate$/m,
	'ssl_certificate_compression on: certificate compressed');
like(client(8993, '-tls1_3 -msg'), qr/^<<< .*, Certificate$/m,
	'ssl_certificate_compression off: certificate not compressed');

like(client(8992, ''), $ok,
	'proxy off: nginx sets it but never reads it, server greets');
like(client(8993, ''), $ok, 'proxy default: server greets');

unless (Test::More->builder->is_passing) {
	diag($_) for grep { /certificate|SSL/ } split /\n/, $t->read_file('error.log');
}
