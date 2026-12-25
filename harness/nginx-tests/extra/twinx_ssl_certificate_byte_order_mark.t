#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl rewrite socket_ssl/)
	->has_daemon('openssl')->plan(4);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key marked.key;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate marked.crt;
        ssl_trusted_certificate marked.crt;
        return 200 OK;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;

        ssl_certificate joined.crt;
        return 200 OK;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  localhost;

        ssl_certificate apart.crt;
        return 200 OK;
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

foreach my $name ('localhost', 'other') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

my $mark = "\xef\xbb\xbf";
my $crt = $t->read_file('localhost.crt');
my $other = $t->read_file('other.crt');

$t->write_file('marked.crt', $mark . $crt);
$t->write_file('marked.key', $mark . $t->read_file('localhost.key'));
$t->write_file('joined.crt', $mark . $crt . $mark . $other);
$t->write_file('apart.crt', $crt . "\n" . $mark . $other);

$t->run();

like(http_get('/', SSL => 1), qr/200 OK/, 'certificate and key with a mark');
is(sent(8443), 1, 'certificate with a mark sent');
is(sent(8444), 2, 'mark after the end of a certificate');
is(sent(8445), 1, 'mark after an empty line, certificate skipped');

sub sent {
	my ($port) = @_;

	my $s = http('', start => 1, SSL => 1,
		PeerAddr => '127.0.0.1:' . port($port)) or return 0;
	my @certs = $s->peer_certificates();
	return scalar @certs;
}
