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

        location /outside {
            proxy_ssl_name www.example.org;
            proxy_pass https://127.0.0.1:8444;
        }

        location /purpose {
            proxy_ssl_name www.example.org;
            proxy_pass https://127.0.0.1:8446;
        }

        location /permitted {
            proxy_ssl_name example.com;
            proxy_pass https://127.0.0.1:8445;
        }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate outside.crt;
        ssl_certificate_key outside.key;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate permitted.crt;
        ssl_certificate_key permitted.key;

        return 200 "upstream";
    }

    server {
        listen       127.0.0.1:8446 ssl;
        server_name  localhost;

        ssl_certificate purpose.crt;
        ssl_certificate_key purpose.key;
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
[ dir ]
O = Example
EOF

my $names = 'nameConstraints=critical,permitted;DNS:example.com,'
	. 'permitted;email:example.com,permitted;IP:10.0.0.0/255.0.0.0,'
	. 'excluded;DNS:no.example.com';

my $permitted = 'permitted subtree violation';
my $excluded = 'excluded subtree violation';

my @cases = (
	['permitted', 'names', '/CN=end', 'DNS:example.com'],
	['subdomain', 'names', '/CN=end', 'DNS:www.example.com'],
	['outside', 'names', '/CN=end', 'DNS:www.example.org', $permitted],
	['excluded', 'names', '/CN=end', 'DNS:a.no.example.com', $excluded],
	['cn', 'names', '/CN=www.example.com', undef],
	['cn_outside', 'names', '/CN=www.example.org', undef, $permitted],
	['cn_san', 'names', '/CN=www.example.org', 'DNS:example.com'],
	['ip', 'names', '/CN=end', 'IP:10.1.2.3'],
	['ip_outside', 'names', '/CN=end', 'IP:192.0.2.1', $permitted],
	['email', 'names', '/CN=end', 'email:a@example.com'],
	['email_outside', 'names', '/CN=end', 'email:a@example.org',
		$permitted],
	['dir', 'dirs', '/O=example/CN=end', undef],
	['dir_outside', 'dirs', '/O=Other/CN=end', undef, $permitted],
);

cert('localhost', '/CN=localhost', 0);
cert('root', '/CN=root', 1);
cert('names', '/CN=names', 1, 'root', $names);
cert('dirs', '/O=Example/CN=dirs', 1, 'root',
	'nameConstraints=critical,permitted;dirName:dir');

foreach my $case (@cases) {
	my ($name, $ca, $subject, $san) = @$case;
	cert($name, $subject, 0, $ca, $san ? "subjectAltName=$san" : ());
	$t->write_file("$name.crt",
		$t->read_file("$name.crt") . $t->read_file("$ca.crt"));
}

cert('purpose', '/CN=end', 0, 'names', 'subjectAltName=DNS:www.example.org',
	'extendedKeyUsage=clientAuth');
$t->write_file('purpose.crt',
	$t->read_file('purpose.crt') . $t->read_file('names.crt'));

$t->write_file('roots.crt', $t->read_file('root.crt'));

$t->run()->plan(@cases + 5);

http_get('/', SSL => 1, SSL_cert_file => "$d/$_->[0].crt",
	SSL_key_file => "$d/$_->[0].key") for @cases;

like(http_get('/permitted'), qr/200 OK.*upstream/s, 'upstream permitted');
like(http_get('/outside'), qr/502 Bad/, 'upstream outside');
like(http_get('/purpose'), qr/502 Bad/, 'upstream outside, other purpose');

$t->stop();

my @lines = split /\n/, $t->read_file('verify.log');

foreach my $case (@cases) {
	is(shift @lines, $case->[4] ? "FAILED:$case->[4]" : 'SUCCESS',
		"verify $case->[0]");
}

like($t->read_file('error.log'),
	qr/upstream SSL certificate verify error: \((?:\d+:)?$permitted\)/,
	'upstream error');
like($t->read_file('error.log'),
	qr/verify error: \((?:\d+:)?unsuitable certificate purpose\)/,
	'upstream first error');

sub cert {
	my ($name, $subject, $is_ca, $ca, @ext) = @_;
	my $signer = $ca ? "-CA $d/$ca.crt -CAkey $d/$ca.key" : '';
	my $constraints = $is_ca ? 'CA:TRUE' : 'CA:FALSE';
	my $ext = join ' ', map { "-addext '$_'" }
		"basicConstraints=critical,$constraints", @ext;

	system("openssl req -x509 -new -days 1 $ext "
		. "-config $d/openssl.conf -subj '$subject' $signer "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

###############################################################################
