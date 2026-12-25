#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_client_certificate root.crt;
    ssl_verify_depth 2;

    log_format verify '$ssl_client_verify';
    access_log %%TESTDIR%%/verify.log verify;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_verify_client on;

        return 200 "verify:$ssl_client_verify";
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

foreach my $cert (['localhost', ''], ['root', '-x509v1'],
	['int', '-x509v1', 'root'], ['direct', '', 'root'], ['end', '', 'int'])
{
	my ($name, $version, $ca) = @$cert;
	my $signer = $ca ? "-CA $d/$ca.crt -CAkey $d/$ca.key" : '';

	system("openssl req -x509 $version -new -days 1 "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

foreach my $name ('root', 'int') {
	like(`openssl x509 -in $d/$name.crt -noout -text`, qr/Version: 1 /,
		"$name version");
}

$t->write_file('chain.crt', $t->read_file('end.crt') . $t->read_file('int.crt'));

$t->run()->plan(5);

like(get('direct', 'direct'), qr/200 OK.*verify:SUCCESS/s, 'self-signed issuer');
like(get('chain', 'end'), qr/400 Bad.*The SSL certificate error/s,
	'issuer not self-signed');

$t->stop();

is($t->read_file('verify.log'),
	"SUCCESS\nFAILED:unsuitable certificate purpose\n", 'verify variable');

sub get {
	my ($cert, $key) = @_;
	return http_get('/', SSL => 1, SSL_cert_file => "$d/$cert.crt",
		SSL_key_file => "$d/$key.key") // '';
}

###############################################################################
