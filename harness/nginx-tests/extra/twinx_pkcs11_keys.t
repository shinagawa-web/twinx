#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Socket::SSL; };
plan(skip_all => 'IO::Socket::SSL not installed') if $@;

my $t = Test::Nginx->new()
	->has(qw/http proxy http_ssl stream stream_ssl stream_return/)
	->has(qw/mail mail_ssl imap openssl:3/)
	->has_daemon('openssl')->has_daemon('softhsm2-util');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

env SOFTHSM2_CONF;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass https://127.0.0.1:8081;
            proxy_ssl_certificate localhost.crt;
            proxy_ssl_certificate_key "store:pkcs11:token=NginxZero;object=nx_key_0";
            proxy_ssl_password_file pin.txt;
        }
    }

    server {
        listen       127.0.0.1:8081 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_verify_client optional_no_ca;

        location / {
            return 200 "dn:$ssl_client_s_dn\n";
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8082 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key "store:pkcs11:token=NginxZero;object=nx_key_0";
        ssl_password_file pin.txt;
        return "stream ok";
    }

    server {
        listen       127.0.0.1:8083;
        proxy_pass   127.0.0.1:8081;
        proxy_ssl    on;
        proxy_ssl_certificate localhost.crt;
        proxy_ssl_certificate_key "store:pkcs11:token=NginxZero;object=nx_key_0";
        proxy_ssl_password_file pin.txt;
    }
}

mail {
    auth_http  http://127.0.0.1:8080/mail/auth;

    server {
        listen     127.0.0.1:8993 ssl;
        protocol   imap;
        ssl_certificate localhost.crt;
        ssl_certificate_key "store:pkcs11:token=NginxZero;object=nx_key_0";
        ssl_password_file pin.txt;
    }
}

EOF

my $libsofthsm2_path;
my @so_paths = (
	'/usr/lib/softhsm',
	'/usr/local/lib/softhsm',
	'/opt/local/lib/softhsm',
	'/lib64',
	split /:/, $ENV{TEST_NGINX_SOFTHSM} || ''
);

for my $so_path (@so_paths) {
	$so_path .= '/libsofthsm2.so';
	if (-e $so_path) {
		$libsofthsm2_path = $so_path;
		last;
	}
};

plan(skip_all => "libsofthsm2.so not found") unless $libsofthsm2_path;

my $openssl_conf = <<EOF;
openssl_conf = openssl_def

[openssl_def]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
pkcs11-module-path = $libsofthsm2_path
pkcs11-module-cache-pins = cache
pkcs11-module-quirks = no-deinit no-operation-state
activate = 1

[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

$t->write_file('openssl.conf', $openssl_conf);

my $d = $t->testdir();

$t->write_file('softhsm2.conf', <<EOF);
directories.tokendir = $d/tokens/
objectstore.backend = file
EOF

mkdir($d . '/tokens');

$ENV{SOFTHSM2_CONF} = "$d/softhsm2.conf";
$ENV{OPENSSL_CONF} = "$d/openssl.conf";

system('softhsm2-util --init-token --slot 0 --label NginxZero '
	. '--pin 1234 --so-pin 1234 '
	. ">>$d/openssl.out 2>&1");

system("openssl genrsa -out $d/localhost.key 2048 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create private key: $!\n";

system("softhsm2-util --import $d/localhost.key --id 00 --label nx_key_0 "
	. '--token NginxZero --pin 1234 '
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't import private key: $!\n";

system('openssl req -x509 -new '
	. "-subj /CN=localhost/ -out $d/localhost.crt -text -passin pass:1234 "
	. '-key "pkcs11:token=NginxZero;object=nx_key_0" '
	. ">>$d/openssl.out 2>&1") == 0
	or plan(skip_all => "missing pkcs11-provider");

$t->write_file('pin.txt', '1234');

$t->run()->plan(4);

###############################################################################

like(http_get('/'), qr/dn:CN=localhost/, 'proxy_ssl_certificate_key on a token');
like(http_get('/', PeerAddr => '127.0.0.1:' . port(8083)),
	qr/dn:CN=localhost/, 'stream proxy_ssl_certificate_key on a token');
is(tls_line(8082), 'stream ok', 'stream ssl_certificate_key on a token');
like(tls_line(8993), qr/^\* OK/, 'mail ssl_certificate_key on a token');

###############################################################################

sub tls_line {
	my ($port) = @_;
	my $line;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		my $s = IO::Socket::SSL->new(
			PeerAddr => '127.0.0.1:' . port($port),
			SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		) or die "$IO::Socket::SSL::SSL_ERROR\n";
		$line = $s->getline();
		alarm(0);
	};
	alarm(0);

	return $line;
}

###############################################################################
