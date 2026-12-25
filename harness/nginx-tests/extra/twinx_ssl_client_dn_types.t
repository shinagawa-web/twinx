#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use MIME::Base64;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl rewrite socket_ssl/)
	->has_daemon('openssl')->plan(16);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        ssl_verify_client optional_no_ca;

        add_header X-S [$ssl_client_s_dn];
        add_header X-I [$ssl_client_i_dn];
        add_header X-S-Legacy [$ssl_client_s_dn_legacy];
        add_header X-I-Legacy [$ssl_client_i_dn_legacy];

        location / {
            return 204;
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

openssl($d, 'req -x509 -new -subj /CN=localhost/ '
	. "-out $d/localhost.crt -keyout $d/localhost.key");
system("openssl genrsa -out $d/client.key 2048 >>$d/openssl.out 2>&1") == 0
	or die "Can't create key: $!\n";

my $subject = "A,\xe9";
my $issuer = "#\xe9 ";

my %types = (
	T61String => [20, 'C'],
	IA5String => [22, 'C'],
	BMPString => [30, 'n'],
	UniversalString => [28, 'N'],
);

foreach my $type (sort keys %types) {
	my ($tag, $unit) = @{$types{$type}};
	certificate($t, $type, $tag, map {
		pack("$unit*", unpack('C*', $_))
	} $subject, $issuer);
}

$t->run();

my %zeros = (C => '', n => '\x00', N => '\x00\x00\x00');

foreach my $type (sort keys %types) {
	my $z = $zeros{$types{$type}[1]};
	my $r = get($t, $type);

	is(value($r, 'X-S'), 'CN=A\,\C3\A9', "$type subject");
	is(value($r, 'X-I'), 'CN=\#\C3\A9\ ', "$type issuer");
	is(value($r, 'X-S-Legacy'), "/CN=${z}A${z},${z}\\xE9",
		"$type subject legacy");
	is(value($r, 'X-I-Legacy'), "/CN=${z}#${z}\\xE9${z} ",
		"$type issuer legacy");
}

sub openssl {
	my ($d, $command) = @_;
	my $conf = $command =~ /^req/ ? "-config $d/openssl.conf" : '';
	system("openssl $command $conf >>$d/openssl.out 2>&1") == 0
		or die "Can't run openssl $command: $!\n";
}

sub certificate {
	my ($t, $name, $tag, $subject, $issuer) = @_;
	my $d = $t->testdir();
	my $n = length($subject);
	my ($s, $i) = ('S' x $n, 'I' x $n);

	openssl($d, "req -x509 -new -subj /CN=$i/ -out $d/ca.crt "
		. "-keyout $d/ca.key");
	openssl($d, "req -new -key $d/client.key -subj /CN=$s/ "
		. "-out $d/client.csr");
	openssl($d, "x509 -req -in $d/client.csr -CA $d/ca.crt "
		. "-CAkey $d/ca.key -set_serial 1 -outform DER "
		. "-out $d/client.der");

	my $der = $t->read_file('client.der');
	my $head = chr($tag) . chr($n);
	$der =~ s/.\Q${\ chr($n)}\E$s/$head$subject/s or die "No subject\n";
	$der =~ s/.\Q${\ chr($n)}\E$i/$head$issuer/s or die "No issuer\n";

	$t->write_file("$name.crt", "-----BEGIN CERTIFICATE-----\n"
		. encode_base64($der) . "-----END CERTIFICATE-----\n");
}

sub get {
	my ($t, $name) = @_;
	my $d = $t->testdir();

	return http_get(
		'/',
		PeerAddr => '127.0.0.1:' . port(8443),
		SSL => 1,
		SSL_cert_file => "$d/$name.crt",
		SSL_key_file => "$d/client.key"
	);
}

sub value {
	my ($r, $name) = @_;
	return ($r || '') =~ /^$name: \[(.*)\]\x0d$/m ? $1 : undef;
}
