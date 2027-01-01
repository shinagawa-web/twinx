#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl stream stream_ssl/)
	->has(qw/stream_return rewrite/)->has_daemon('openssl')->plan(8);

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

my %globals = (http => '%%TEST_GLOBALS_HTTP%%', stream => '');

foreach my $module ('http', 'stream') {
	my $empty = 'ssl_stapling_file "";';
	my $missing = 'ssl_stapling_file missing.der;';

	like(check($module, '', $empty), qr/^0 .*ssl_stapling" ignored, issuer/s,
		"$module, empty file");
	like(check($module, $missing, $empty),
		qr/^0 .*ssl_stapling" ignored, issuer/s,
		"$module, empty file below a file");
	like(check($module, $empty, ''), qr/^0 .*ssl_stapling" ignored, issuer/s,
		"$module, empty file inherited");
	like(check($module, $empty, $missing), qr/^[^0].*missing\.der/s,
		"$module, file below an empty file");
}

undef $t;

sub check {
	my ($module, $outer, $inner) = @_;

	$t->write_file_expand("$module.conf", <<EOF);

%%TEST_GLOBALS%%

daemon off;

events {
}

$module {
    $globals{$module}

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_stapling on;
    $outer

    server {
        listen 127.0.0.1:8443 ssl;
        @{[$module eq 'http' ? 'return 200;' : 'return ok;']}
        $inner
    }
}

EOF

	my $out = `$Test::Nginx::NGINX -t -p $d/ -c $d/$module.conf 2>&1`;
	return ($? >> 8) . " $out";
}
