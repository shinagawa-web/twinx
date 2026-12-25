#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy socket_ssl/)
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
    ssl_client_certificate roots.crt;
    ssl_verify_depth 2;

    log_format verify '$ssl_client_verify';
    access_log off;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_verify_client on;
        access_log %%TESTDIR%%/verify.log verify;

        return 200 "verify:$ssl_client_verify";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_ssl_verify on;
        proxy_ssl_verify_depth 2;
        proxy_ssl_trusted_certificate roots.crt;

        location /without {
            proxy_ssl_name end_without;
            proxy_pass https://127.0.0.1:8444;
        }

        location /with {
            proxy_ssl_name end_with;
            proxy_pass https://127.0.0.1:8445;
        }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate chain_without.crt;
        ssl_certificate_key end_without.key;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate chain_with.crt;
        ssl_certificate_key end_with.key;

        return 200 "upstream";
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

foreach my $cert (['localhost'], ['root', 'keyCertSign'],
	['root_without', 'digitalSignature'],
	['int_without', 'digitalSignature', 'root'],
	['int_with', 'keyCertSign', 'root'], ['int_none', '', 'root'],
	['end_without', undef, 'int_without'], ['end_with', undef, 'int_with'],
	['end_none', undef, 'int_none'], ['direct', undef, 'root_without'])
{
	my ($name, $usage, $ca) = @$cert;
	my $signer = $ca ? "-CA $d/$ca.crt -CAkey $d/$ca.key" : '';
	my $constraints = defined $usage ? 'CA:TRUE' : 'CA:FALSE';
	my $ext = $usage ? "-addext keyUsage=critical,$usage" : '';

	system("openssl req -x509 -new -days 1 "
		. "-addext basicConstraints=critical,$constraints $ext "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('roots.crt',
	$t->read_file('root.crt') . $t->read_file('root_without.crt'));

foreach my $n (qw/without with none/) {
	$t->write_file("chain_$n.crt",
		$t->read_file("end_$n.crt") . $t->read_file("int_$n.crt"));
}

$t->run()->plan(8);

like(get('chain_without', 'end_without'),
	qr/400 Bad.*The SSL certificate error/s, 'intermediate without');
like(get('chain_with', 'end_with'), qr/200 OK.*verify:SUCCESS/s,
	'intermediate with');
like(get('chain_none', 'end_none'), qr/200 OK.*verify:SUCCESS/s,
	'intermediate with no key usage');
like(get('direct', 'direct'), qr/400 Bad.*The SSL certificate error/s,
	'root without');

like(http_get('/without'), qr/502 Bad/, 'upstream intermediate without');
like(http_get('/with'), qr/200 OK.*upstream/s, 'upstream intermediate with');

$t->stop();

is($t->read_file('verify.log'),
	"FAILED:key usage does not include certificate signing\n"
	. "SUCCESS\nSUCCESS\n"
	. "FAILED:key usage does not include certificate signing\n",
	'verify variable');
like($t->read_file('error.log'),
	qr/upstream SSL certificate verify error: \((?:\d+:)?key usage does not include certificate signing\)/,
	'upstream error');

sub get {
	my ($cert, $key) = @_;
	return http_get('/', SSL => 1, SSL_cert_file => "$d/$cert.crt",
		SSL_key_file => "$d/$key.key") // '';
}

###############################################################################
