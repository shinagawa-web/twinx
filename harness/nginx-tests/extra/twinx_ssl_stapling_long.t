#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl/)->has_daemon('openssl');

plan(skip_all => 'no OCSP support in BoringSSL')
	if $t->has_module('BoringSSL');

my $d = $t->testdir();
my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my %port = (short => 8443, long => 8444, added => 8445, over => 8446);

my $servers = join '', map { <<EOF } sort keys %port;
    server {
        listen 127.0.0.1:$port{$_} ssl;
        ssl_stapling_file $d/$_.der;
    }
EOF

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_stapling on;

$servers
}

EOF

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
	or die "Can't create certificate for localhost: $!\n";

$t->write_file('short.der', answer(10240));
$t->write_file('long.der', answer(40960));
$t->write_file('added.der', answer(10240) . "\0" x 1024000);
$t->write_file('over.der', answer(71680));

$t->run()->plan(8);

is(staple($t, 8443, 'tls1_2'), 'stapled', 'TLS 1.2, short');
is(staple($t, 8443, 'tls1_3'), 'stapled', 'TLS 1.3, short');
is(staple($t, 8444, 'tls1_3'), 'stapled', 'TLS 1.3, long');
is(staple($t, 8445, 'tls1_2'), 'stapled', 'TLS 1.2, bytes added');
is(staple($t, 8445, 'tls1_3'), 'stapled', 'TLS 1.3, bytes added');

my $over = $twinx ? 'connected' : 'failed';
is(staple($t, 8446, 'tls1_2'), $over, 'TLS 1.2, too long');
is(staple($t, 8446, 'tls1_3'), $over, 'TLS 1.3, too long');

is(staple($t, 8443, 'tls1_3'), 'stapled', 'server alive');

sub staple {
	my ($t, $port, $version) = @_;
	my $address = '127.0.0.1:' . port($port);
	my $out = `openssl s_client -connect $address -$version -status </dev/null 2>&1`;
	return 'failed' if $out !~ /Cipher is (?!\(NONE\))/
		or $out =~ /alert|unexpected eof/;
	return $out =~ /OCSP Response Status: successful/ ? 'stapled' : 'connected';
}

sub der {
	my ($tag, $content) = @_;
	return pack('CCNa*', $tag, 0x84, length $content, $content);
}

sub answer {
	my ($size) = @_;
	my $type = "\x06\x09\x2b\x06\x01\x05\x05\x07\x30\x01\x01";
	my $bytes = der(0x04, "\0" x ($size - 38));
	return der(0x30, "\x0a\x01\0" . der(0xa0, der(0x30, $type . $bytes)));
}
