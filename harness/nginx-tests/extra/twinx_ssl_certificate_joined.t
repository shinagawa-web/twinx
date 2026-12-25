#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl rewrite socket_ssl_sni/)
	->has_daemon('openssl')->plan(9);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate $ssl_server_name.crt;
        ssl_certificate_key $ssl_server_name.key;
        return 200 BODY;
    }
}

EOC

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
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

my $crt = $t->read_file('localhost.crt');
my $key = $t->read_file('localhost.key');
my ($open, $shut) = ($crt, $key);
chomp($open, $shut);

my %files = (
	lines => [$crt . $crt, $key],
	blank => ["$open \t\n$crt", $key],
	joined => [$open . $crt, $key],
	later => [$crt . $open . $crt, $key],
	keyjoined => [$crt, $shut . $crt],
	keyafter => [$crt, $open . $crt . $key],
);

foreach my $name (keys %files) {
	$t->write_file("$name.crt", $files{$name}[0]);
	$t->write_file("$name.key", $files{$name}[1]);
}

$t->run();

like(get('lines'), qr/BODY/, 'certificates on their own lines');
like(get('blank'), qr/BODY/, 'blanks after the end line');
unlike(get('joined'), qr/BODY/, 'joined certificates');
unlike(get('later'), qr/BODY/, 'joined certificates after the first');
unlike(get('keyjoined'), qr/BODY/, 'key joined with a certificate');
like(get('keyafter'), qr/BODY/, 'key after joined certificates');

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr/joined.crt": PEM_read_bio_X509_AUX\(\) failed.*bad end line/,
	'joined logged');
like($log, qr/later.crt": PEM_read_bio_X509\(\) failed.*bad end line/,
	'later logged');
like($log, qr/keyjoined.key": PEM_read_bio_PrivateKey\(\) failed.*DECODER/,
	'key logged');

sub get {
	my ($name) = @_;
	return http_get('/', SSL => 1, SSL_hostname => $name) || '';
}
