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
my $missing = 'FAILED:unable to get certificate CRL';
my $critical = 'FAILED:unhandled critical CRL extension';

my @cases = (
	['full', 'SUCCESS', $revoked],
	['ca full', 'SUCCESS', $revoked],
	['ca', $missing, $missing],
	['user', 'SUCCESS', 'SUCCESS'],
	['attribute full', 'SUCCESS', $revoked],
	['attribute', $missing, $missing],
	['reasons full', 'SUCCESS', $revoked],
	['reasons', $missing, $missing],
	['delta full', 'SUCCESS', $revoked],
	['delta', $missing, $missing],
	['critical full', 'SUCCESS', $revoked],
	['critical', $critical, $critical],
);

my $servers = join '', map { my $port = 8443 + $_; <<EOF } 0 .. $#cases;
    server {
        listen       127.0.0.1:%%PORT_$port%% ssl;
        server_name  localhost;
        ssl_crl      case$_.crl;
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

foreach my $cert (['localhost', 1, 'CA:FALSE'], ['root', 1, 'CA:TRUE'],
	['valid', 1000, 'CA:FALSE', "-CA $d/root.crt -CAkey $d/root.key"],
	['revoked', 1001, 'CA:FALSE', "-CA $d/root.crt -CAkey $d/root.key"])
{
	my ($name, $serial, $constraints, $signer) = (@$cert, '');

	run_openssl($d, "req -x509 -new -days 1 -set_serial $serial "
		. "-addext basicConstraints=critical,$constraints "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key");
}

my $idp = 'issuingDistributionPoint = critical, @idp';

foreach my $crl (
	['full', '', '', -10, 1],
	['ca', $idp, 'onlyCA = TRUE'],
	['user', $idp, 'onlyuser = TRUE'],
	['attribute', $idp, 'onlyAA = TRUE'],
	['reasons', $idp, 'onlysomereasons = keyCompromise'],
	['delta', '2.5.29.27 = critical, ASN1:INTEGER:1', ''],
	['critical', '1.2.3.4 = critical, ASN1:NULL', ''])
{
	my ($name, $extension, $section, $last, $listed) = (@$crl, -9);

	$t->write_file("$name.txt", $listed ? join("\t", 'R',
		stamp(10), stamp(-20), '03E9', 'unknown',
		'/CN=revoked') . "\n" : '');
	$t->write_file("$name.conf", <<EOF);
[ ca ]
default_ca = myca
[ myca ]
database = $d/$name.txt
default_md = sha256
crl_extensions = crl
[ crl ]
2.5.29.20 = ASN1:INTEGER:2
$extension
[ idp ]
$section
EOF
	run_openssl($d, "ca -gencrl -config $d/$name.conf -cert $d/root.crt "
		. "-keyfile $d/root.key -crl_lastupdate " . stamp($last)
		. " -crl_nextupdate " . stamp(10) . " -out $d/$name.crl");
}

foreach my $n (0 .. $#cases) {
	$t->write_file("case$n.crl", join '',
		map { $t->read_file("$_.crl") } split / /, $cases[$n][0]);
}

$t->write_file('index.html', '');
$t->run()->plan(2 * @cases);

foreach my $n (0 .. $#cases) {
	my ($name, $valid, $other) = @{$cases[$n]};
	is(verify($d, $n, 'valid'), $valid, "$name, valid");
	is(verify($d, $n, 'revoked'), $other, "$name, revoked");
}

sub verify {
	my ($d, $n, $cert) = @_;
	my $r = http_get('/', PeerAddr => '127.0.0.1:' . port(8443 + $n),
		SSL => 1, SSL_cert_file => "$d/$cert.crt",
		SSL_key_file => "$d/$cert.key") // '';
	return $r =~ /X-Verify: ([^\r\n]*)/ ? $1 : undef;
}

sub stamp {
	return strftime('%y%m%d%H%M%SZ', gmtime(time() + $_[0] * 86400));
}

sub run_openssl {
	my ($d, $command) = @_;
	system("openssl $command >>$d/openssl.out 2>&1") == 0
		or die "Can't run openssl $command: $!\n" . `cat $d/openssl.out`;
}

###############################################################################
