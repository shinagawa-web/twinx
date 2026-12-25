#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use POSIX qw/strftime/;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

my $revoked = 'FAILED:certificate revoked';
my @cases = (
	['older', 'newer_revoked', $revoked],
	['older_revoked', 'newer', 'SUCCESS'],
	['expired', 'older_revoked', $revoked],
	['expired_revoked', 'older', 'SUCCESS'],
	['future', 'older_revoked', $revoked],
	['future_revoked', 'older', 'SUCCESS'],
	['expired', 'future', 'FAILED:CRL is not yet valid'],
	['expired_older', 'expired', 'FAILED:CRL has expired'],
);
my @pairs = map { my ($x, $y, $e) = @$_; ([$x, $y, $e], [$y, $x, $e]) } @cases;

my $servers = join '', map { my $port = 8443 + $_; <<EOF } 0 .. $#pairs;
    server {
        listen       127.0.0.1:%%PORT_$port%% ssl;
        server_name  localhost;
        ssl_crl      pair$_.crl;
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
    ssl_client_certificate root.crt;
    ssl_verify_client on;

    add_header X-Verify \$ssl_client_verify always;

$servers}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

foreach my $db (qw/none revoked/) {
	$t->write_file("$db.conf", <<EOF);
[ ca ]
default_ca = myca
[ myca ]
database = $d/$db.txt
default_md = sha256
crl_extensions = crl
[ crl ]
authorityKeyIdentifier = keyid:always
EOF
}

$t->write_file('none.txt', '');
$t->write_file('revoked.txt', join("\t", 'R', stamp(10), stamp(-20), '03E8',
	'unknown', '/CN=client') . "\n");

foreach my $cert (['localhost', 'CA:FALSE'], ['root', 'CA:TRUE'],
	['client', 'CA:FALSE', "-CA $d/root.crt -CAkey $d/root.key"])
{
	my ($name, $constraints, $signer) = (@$cert, '');

	run_openssl("req -x509 -new -days 1 -set_serial "
		. ($name eq 'client' ? 1000 : 1)
		. " -addext basicConstraints=critical,$constraints "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key");
}

my %times = (older => [-10, 10], newer => [-9, 10], expired => [-2, -1],
	expired_older => [-4, -3], future => [5, 10]);

foreach my $name (keys %times) {
	my ($last, $next) = map { stamp($_) } @{$times{$name}};

	foreach (['none', $name], ['revoked', "${name}_revoked"]) {
		my ($db, $out) = @$_;
		run_openssl("ca -gencrl -config $d/$db.conf -cert $d/root.crt "
			. "-keyfile $d/root.key -crl_lastupdate $last "
			. "-crl_nextupdate $next -out $d/$out.crl");
	}
}

foreach (0 .. $#pairs) {
	my ($first, $second) = @{$pairs[$_]};
	$t->write_file("pair$_.crl", $t->read_file("$first.crl")
		. $t->read_file("$second.crl"));
}

$t->write_file('index.html', '');
$t->run()->plan(scalar @pairs);

foreach (0 .. $#pairs) {
	my ($first, $second, $expected) = @{$pairs[$_]};
	my $r = http_get('/', PeerAddr => '127.0.0.1:' . port(8443 + $_),
		SSL => 1, SSL_cert_file => "$d/client.crt",
		SSL_key_file => "$d/client.key") // '';
	my ($verify) = $r =~ /X-Verify: ([^\r\n]*)/;
	is($verify, $expected, "$first, $second");
}

sub stamp {
	return strftime('%y%m%d%H%M%SZ', gmtime(time() + $_[0] * 86400));
}

sub run_openssl {
	my ($command) = @_;
	system("openssl $command >>$d/openssl.out 2>&1") == 0
		or die "Can't run openssl $command: $!\n" . `cat $d/openssl.out`;
}

###############################################################################
