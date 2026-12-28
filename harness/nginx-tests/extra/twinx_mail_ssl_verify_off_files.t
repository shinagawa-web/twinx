#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/mail mail_ssl imap/)
	->has_daemon('openssl')->plan(6);

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system("openssl req -x509 -new -config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

my $ca = 'ssl_client_certificate localhost.crt;';

foreach my $case (['ssl_trusted_certificate', $ca],
	['ssl_client_certificate', ''], ['ssl_crl', $ca])
{
	my ($name, $other) = @$case;
	my $files = "$other $name missing.pem;";

	like(config_test($t, "ssl_verify_client off; $files"),
		qr/test is successful/, "$name is not read with verification off");
	like(config_test($t, "ssl_verify_client on; $files"),
		qr/\[emerg\].*missing\.pem/, "$name is read with verification on");
}

sub config_test {
	my ($t, $directives) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http  http://127.0.0.1:8080/mail/auth;

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    server {
        listen     127.0.0.1:8993 ssl;
        protocol   imap;
        $directives
    }
}

EOF

	return `$Test::Nginx::NGINX -t -p $d/ -c nginx.conf -e error.log 2>&1`;
}
