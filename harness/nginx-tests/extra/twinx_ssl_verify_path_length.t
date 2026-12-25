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
    ssl_client_certificate roots.crt;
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

foreach my $cert (['localhost', 'CA:FALSE'], ['root0', 'CA:TRUE,pathlen:0'],
	['int0', 'CA:TRUE', 'root0'], ['end0', 'CA:FALSE', 'int0'],
	['direct', 'CA:FALSE', 'root0'], ['root1', 'CA:TRUE,pathlen:1'],
	['int1', 'CA:TRUE', 'root1'], ['end1', 'CA:FALSE', 'int1'])
{
	my ($name, $constraints, $ca) = @$cert;
	my $signer = $ca ? "-CA $d/$ca.crt -CAkey $d/$ca.key" : '';

	system("openssl req -x509 -new -days 1 "
		. "-addext basicConstraints=critical,$constraints "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->write_file('roots.crt',
	$t->read_file('root0.crt') . $t->read_file('root1.crt'));

foreach my $n (0, 1) {
	$t->write_file("chain$n.crt",
		$t->read_file("end$n.crt") . $t->read_file("int$n.crt"));
}

$t->run()->plan(4);

like(get('direct', 'direct'), qr/200 OK.*verify:SUCCESS/s,
	'pathlen 0, no intermediate');
like(get('chain0', 'end0'), qr/400 Bad.*The SSL certificate error/s,
	'pathlen 0, one intermediate');
like(get('chain1', 'end1'), qr/200 OK.*verify:SUCCESS/s,
	'pathlen 1, one intermediate');

$t->stop();

is($t->read_file('verify.log'),
	"SUCCESS\nFAILED:path length constraint exceeded\nSUCCESS\n",
	'verify variable');

sub get {
	my ($cert, $key) = @_;
	return http_get('/', SSL => 1, SSL_cert_file => "$d/$cert.crt",
		SSL_key_file => "$d/$key.key") // '';
}

###############################################################################
