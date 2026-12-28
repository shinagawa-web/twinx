#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::IMAP;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_pass stream_ssl mail mail_ssl imap socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server { listen 127.0.0.1:8080; pass 127.0.0.1:8143; }
    server { listen 127.0.0.1:8081; pass 0.0.0.0:%%PORT_8144%%; }
    server { listen 127.0.0.1:8082; pass 0.0.0.0:%%PORT_8145%%; }
    server { listen 127.0.0.1:8083; pass 127.0.0.1:8144; }
    server { listen 127.0.0.1:8084 ssl; pass 127.0.0.1:8143; }
    server { listen 127.0.0.1:8085; pass 127.0.0.1:8993; }
    server { listen 127.0.0.1:8086; pass 127.0.0.1:8145; }
}

mail {
    auth_http  http://127.0.0.1:8090/mail/auth;
    starttls   on;

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server { listen 127.0.0.1:8143; protocol imap; imap_capabilities EXACT; }
    server { listen %%PORT_8144%%; protocol imap; imap_capabilities ANY; }
    server { listen %%PORT_8145%%; protocol imap; imap_capabilities OTHER; }
    server { listen 127.0.0.1:8145; protocol imap; imap_capabilities OWN; }
    server { listen 127.0.0.1:8993 ssl; protocol imap; imap_capabilities TLS; }
}

EOC

$t->write_file('openssl.conf', <<EOC);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOC

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->run()->plan(12);

for my $case (
	[8080, 0, 'EXACT AUTH=PLAIN STARTTLS', 'address'],
	[8081, 0, 'ANY AUTH=PLAIN STARTTLS', 'wildcard listener'],
	[8082, 0, 'OWN AUTH=PLAIN STARTTLS', 'address on a wildcard listener'],
	[8084, 1, 'EXACT AUTH=PLAIN', 'after ssl'],
	[8085, 1, 'TLS AUTH=PLAIN', 'ssl of mail'])
{
	my ($port, $ssl, $capability, $name) = @$case;

	my $s = client($port, $ssl);

	is($s->read() // '', "* OK IMAP4 ready\x0d\x0a", "$name - greeting");

	$s->send('1 CAPABILITY');
	is($s->read() // '', "* CAPABILITY $capability\x0d\x0a",
		"$name - capability");
}

is(client(8083)->read() // '', '', 'address to a wildcard listener');
is(client(8086)->read() // '', '', 'address without a socket of its own');

sub client {
	my ($port, $ssl) = @_;
	return Test::Nginx::IMAP->new(
		PeerAddr => '127.0.0.1:' . port($port),
		$ssl ? (SSL => 1) : ()
	);
}
