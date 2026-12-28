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
	->has(qw/http http_ssl proxy stream stream_ssl socket_ssl/)
	->has_daemon('openssl');

my $d = $t->testdir();

my @keys;
for my $type (qw/rsa ec/) {
	my $new = $type eq 'rsa' ? 'rsa:2048'
		: 'ec -pkeyopt ec_paramgen_curve:prime256v1';
	run($t, "req -x509 -new -nodes -newkey $new -subj /CN=$type/ "
		. "-out $d/$type.pem -keyout $d/$type.key");
	for my $cipher (qw/aes128 aes256 des3/) {
		encrypt($t, $type, $cipher);
		push @keys, [ $type, $cipher, 8443 + @keys ];
	}
}

for (1 .. 10) {
	last if bad_decrypt("$d/rsa-aes256.key");
	encrypt($t, 'rsa', 'aes256');
}
die "wrong password passes the padding\n"
	unless bad_decrypt("$d/rsa-aes256.key");

$t->write_file('password', "wrong\nsecret\n");
$t->write_file('wrong', "wrong\n");
(my $odd = $t->read_file('rsa-aes256.key')) =~ s/AES-256-CBC/AES-257-CBC/;
$t->write_file('odd.key', $odd);

my $servers = join '', map { my ($type, $cipher, $port) = @$_; <<"EOF" } @keys;
    server {
        listen 127.0.0.1:$port ssl;
        ssl_certificate $type.pem;
        ssl_certificate_key $type-$cipher.key;
        return 200 "\$ssl_client_s_dn.";
    }
EOF

$t->write_file_expand('nginx.conf', <<"EOF");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_password_file password;
    ssl_verify_client optional_no_ca;

$servers
    server {
        listen 127.0.0.1:8080;
        location / {
            proxy_pass https://127.0.0.1:8443;
            proxy_ssl_certificate rsa.pem;
            proxy_ssl_certificate_key rsa-aes256.key;
            proxy_ssl_password_file password;
        }
    }
}

stream {
    server {
        listen 127.0.0.1:8449 ssl;
        ssl_certificate ec.pem;
        ssl_certificate_key ec-aes256.key;
        ssl_password_file password;
        return "HTTP/1.0 200 OK\\r\\n\\r\\nstream";
    }
}
EOF

$t->run()->plan(@keys + 5);

for (@keys) {
	my ($type, $cipher, $port) = @$_;
	like(https($port), qr/200 OK/, "$type key, $cipher");
}
like(http_get('/'), qr/CN=rsa\.$/, 'proxy_ssl_certificate_key');
like(https(8449), qr/stream/, 'stream');

my $pem = 'error:04800065:PEM routines::bad decrypt';
is(refused($t, 'rsa-aes256.key', 'ssl_password_file wrong;'),
	"1 error:1C800064:Provider routines::bad decrypt $pem", 'wrong password');
is(refused($t, 'odd.key', 'ssl_password_file password;'),
	'1 error:04800072:PEM routines::unsupported encryption', 'unknown cipher');
like(refused($t, 'rsa-aes256.key', ''),
	qr/^1 .*error:04800068:PEM routines::bad password read$/,
	'no password file');

sub run {
	my ($t, $command) = @_;
	my $d = $t->testdir();
	system("openssl $command >>$d/openssl.out 2>&1") == 0
		or die "openssl $command failed\n";
}

sub encrypt {
	my ($t, $type, $cipher) = @_;
	my $d = $t->testdir();
	run($t, "pkey -in $d/$type.key -traditional -$cipher "
		. "-passout pass:secret -out $d/$type-$cipher.key");
}

sub bad_decrypt {
	my ($key) = @_;
	return `openssl rsa -in $key -passin pass:wrong -noout 2>&1`
		=~ /bad decrypt/;
}

sub https {
	my ($port) = @_;
	return http_get('/', PeerAddr => '127.0.0.1:' . port($port), SSL => 1);
}

sub refused {
	my ($t, $key, $password) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', <<"EOF");
%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8450 ssl;
        ssl_certificate rsa.pem;
        ssl_certificate_key $key;
        $password
    }
}
EOF

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1 </dev/null`;
	my $code = $? >> 8;
	return "$code $1" if $err =~ /cannot load certificate key "\Q$d\E\/\Q$key\E": PEM_read_bio_PrivateKey\(\) failed \(SSL: (.*)\)$/m;
	return "$code $err";
}
