#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use MIME::Base64;
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl/)->has_daemon('openssl');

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
	. "-out $d/cert.pem -keyout $d/plain.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";
system("openssl pkcs8 -topk8 -in $d/plain.key -out $d/good.key "
	. "-scrypt -scrypt_N 16 -scrypt_r 8 -scrypt_p 1 -passout pass:secret "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't encrypt the key: $!\n";
$t->write_file('password', "secret\n");

my $illegal = 'error:030000AB:digital envelope routines::illegal scrypt parameters';
my $refused = 'cannot load certificate key "D/cert.key": '
	. "PEM_read_bio_PrivateKey() failed (SSL: $illegal $illegal)";

my @cases = (
	[ 'good numbers', 16, 8, 1, 'ok' ],
	[ 'N = 0', 0, 8, 1, $refused ],
	[ 'N = 3', 3, 8, 1, $refused ],
	[ 'r = 0', 16, 0, 1, $refused ],
	[ 'p = 0', 16, 8, 0, $refused ],
);

$t->plan(scalar @cases);

for my $case (@cases) {
	my ($name, $n, $r, $p, $want) = @$case;
	is(said($t, $n, $r, $p), $want, "scrypt key, $name");
}

sub said {
	my ($t, @numbers) = @_;
	my $d = $t->testdir();

	my ($body) = $t->read_file('good.key') =~ /-----\n(.*?)\n-----/s;
	my $der = decode_base64($body);
	my $at = index($der, pack('C*', 2, 1, 16, 2, 1, 8, 2, 1, 1));
	die "No scrypt numbers in the key\n" if $at < 0;
	substr($der, $at, 9) = pack('C*', map { (2, 1, $_) } @numbers);
	(my $lines = encode_base64($der, '')) =~ s/(.{1,64})/$1\n/g;
	$t->write_file('cert.key', "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
		. $lines . "-----END ENCRYPTED PRIVATE KEY-----\n");

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8443 ssl;
        ssl_certificate cert.pem;
        ssl_certificate_key cert.key;
        ssl_password_file password;
    }
}
EOF

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return 'ok' if $err =~ /test is successful/;
	$err =~ s/\Q$d\E\/?/D\//g;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? $1 : $err;
}
