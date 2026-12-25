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
my @cases = (
	[ 'N', '65536 3 1', '02030100000201030201', '02030200000201030201' ],
	[ 'r', '32768 7 1', '02030080000201070201', '02030080000201080201' ],
	[ 'p', '2 8 32764', '02010202010802027ffc', '02010202010802027ffd' ],
	[ 'N for r', '32768 1 1', '02030080000201010201', '02030100000201010201' ],
);

for my $i (0 .. $#cases) {
	my ($n, $r, $p) = split / /, $cases[$i][1];
	system("openssl pkcs8 -topk8 -in $d/plain.key -out $d/good$i.key "
		. "-scrypt -scrypt_N $n -scrypt_r $r -scrypt_p $p "
		. "-passout pass:secret >>$d/openssl.out 2>&1") == 0
		or die "Can't encrypt the key: $!\n";
}

$t->write_file('password', "secret\n");
$t->write_file('index.html', 'SEE-THIS');

my $error = 'error:030000AC:digital envelope routines::memory limit exceeded '
	. 'error:030000AB:digital envelope routines::illegal scrypt parameters';
my $refused = 'cannot load certificate key "D/cert.key": '
	. "PEM_read_bio_PrivateKey() failed (SSL: $error $error)";

$t->plan(1 + 2 * @cases);

conf($t, $t->read_file('good0.key'));
$t->run();

like(http_get('/', SSL => 1), qr/SEE-THIS/, 'started with a key below the limit');

$t->stop();

for my $i (0 .. $#cases) {
	my ($name, undef, $below, $above) = @{$cases[$i]};
	my $key = $t->read_file("good$i.key");
	is(said($t, $key), 'ok', "$name below the limit");
	is(said($t, changed($key, $below, $above)), $refused,
		"$name above the limit");
}

sub changed {
	my ($key, $from, $to) = @_;
	my ($body) = $key =~ /-----\n(.*?)\n-----/s;
	my $der = decode_base64($body);
	my $at = index($der, pack('H*', $from));
	die "No scrypt numbers in the key\n" if $at < 0;
	substr($der, $at, length($to) / 2) = pack('H*', $to);
	(my $lines = encode_base64($der, '')) =~ s/(.{1,64})/$1\n/g;
	return "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
		. $lines . "-----END ENCRYPTED PRIVATE KEY-----\n";
}

sub conf {
	my ($t, $key) = @_;
	$t->write_file('cert.key', $key);
	$t->write_file_expand('nginx.conf', <<"EOF");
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
}

sub said {
	my ($t, $key) = @_;
	my $d = $t->testdir();
	conf($t, $key);

	my $err = `$Test::Nginx::NGINX -p $d/ -c nginx.conf -e test.log -t 2>&1`;
	return 'ok' if $err =~ /test is successful/;
	$err =~ s/\Q$d\E\/?/D\//g;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? $1 : $err;
}
