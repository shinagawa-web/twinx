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

        location /critical {
            proxy_ssl_name end_critical;
            proxy_pass https://127.0.0.1:8444;
        }

        location /known {
            proxy_ssl_name end_upstream;
            proxy_pass https://127.0.0.1:8445;
        }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate chain_critical.crt;
        ssl_certificate_key end_critical.key;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate chain_upstream.crt;
        ssl_certificate_key end_upstream.key;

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

my $critical = '1.2.3.4=critical,ASN1:NULL';
my $plain = '1.2.3.4=ASN1:NULL';

my @ca = map { "$_=critical," . {
	keyUsage => 'keyCertSign',
	certificatePolicies => '1.2.3.5',
	policyMappings => '1.2.3.5:1.2.3.6',
	policyConstraints => 'requireExplicitPolicy:3',
	inhibitAnyPolicy => '2',
	nameConstraints => 'excluded;DNS:example.org',
}->{$_} } qw/keyUsage certificatePolicies policyMappings policyConstraints
	inhibitAnyPolicy nameConstraints/;

my @end = ('keyUsage=critical,digitalSignature',
	'extendedKeyUsage=critical,clientAuth,serverAuth',
	'subjectAltName=critical,DNS:end_known',
	'crlDistributionPoints=critical,URI:http://example.com/crl',
	'nsCertType=critical,client,server', 'noCheck=critical,ignored');

foreach my $cert (['localhost', 0], ['root', 1],
	['root_critical', 1, undef, $critical], ['root_plain', 1, undef, $plain],
	['int', 1, 'root'], ['int_critical', 1, 'root', $critical],
	['int_plain', 1, 'root', $plain], ['int_known', 1, 'root', @ca],
	['end_critical', 0, 'int_critical'], ['end_plain', 0, 'int_plain', $plain],
	['end_known', 0, 'int_known', @end], ['end_upstream', 0, 'int_known'],
	['end_own', 0, 'int', $critical],
	['direct_critical', 0, 'root_critical'],
	['direct_plain', 0, 'root_plain'])
{
	my ($name, $is_ca, $ca, @ext) = @$cert;
	my $signer = $ca ? "-CA $d/$ca.crt -CAkey $d/$ca.key" : '';
	my $constraints = $is_ca ? 'CA:TRUE' : 'CA:FALSE';
	my $ext = join ' ', map { "-addext '$_'" }
		"basicConstraints=critical,$constraints", @ext;

	system("openssl req -x509 -new -days 1 $ext "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('roots.crt', join '',
	map { $t->read_file("$_.crt") } qw/root root_critical root_plain/);

foreach my $c (['critical'], ['plain'], ['known'], ['own', 'int'],
	['upstream', 'int_known']) {
	my ($n, $int) = ($c->[0], $c->[1] || "int_$c->[0]");
	$t->write_file("chain_$n.crt",
		$t->read_file("end_$n.crt") . $t->read_file("$int.crt"));
}

$t->run()->plan(12);

like(get('chain_critical', 'end_critical'),
	qr/400 Bad.*The SSL certificate error/s, 'intermediate critical');
like(get('chain_own', 'end_own'),
	qr/400 Bad.*The SSL certificate error/s, 'end critical');
like(get('chain_own', 'end_own', SSL_version => 'TLSv1_2'),
	qr/400 Bad.*The SSL certificate error/s, 'end critical, TLSv1.2');
like(get('direct_critical', 'direct_critical'),
	qr/400 Bad.*The SSL certificate error/s, 'root critical');
like(get('chain_plain', 'end_plain'), qr/200 OK.*verify:SUCCESS/s,
	'intermediate and end not critical');
like(get('direct_plain', 'direct_plain'), qr/200 OK.*verify:SUCCESS/s,
	'root not critical');
like(get('chain_known', 'end_known'), qr/200 OK.*verify:SUCCESS/s,
	'known critical');
like(get('chain_known', 'end_known', SSL_version => 'TLSv1_2'),
	qr/200 OK.*verify:SUCCESS/s, 'known critical, TLSv1.2');

like(http_get('/critical'), qr/502 Bad/, 'upstream critical');
like(http_get('/known'), qr/200 OK.*upstream/s, 'upstream known critical');

$t->stop();

is($t->read_file('verify.log'),
	"FAILED:unhandled critical extension\n" x 4 . "SUCCESS\n" x 4,
	'verify variable');
like($t->read_file('error.log'),
	qr/upstream SSL certificate verify error: \((?:\d+:)?unhandled critical extension\)/,
	'upstream error');

sub get {
	my ($cert, $key, @ssl) = @_;
	return http_get('/', SSL => 1, SSL_cert_file => "$d/$cert.crt",
		SSL_key_file => "$d/$key.key", @ssl) // '';
}

###############################################################################
