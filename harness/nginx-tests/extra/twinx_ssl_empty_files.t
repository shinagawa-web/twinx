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

my $t = Test::Nginx->new()->has(qw/http http_ssl stream stream_ssl/)
	->has(qw/stream_return mail mail_ssl imap socket_ssl/)
	->has_daemon('openssl');

my $d = $t->testdir();

my %ports = (http => 8443, stream => 8453, mail => 8993);
my %inner = (http => 'return 200 $ssl_client_verify;',
	stream => 'return $ssl_client_verify;', mail => 'protocol imap;');
my %outer = (http => '%%TEST_GLOBALS_HTTP%%', stream => '',
	mail => 'auth_http http://127.0.0.1:8080/;');

my @servers = (
	'ssl_trusted_certificate "";',
	'ssl_trusted_certificate ""; ssl_crl "";',
	'ssl_trusted_certificate root.crt; ssl_client_certificate "";
        ssl_crl "";',
	'ssl_trusted_certificate ""; ssl_client_certificate "";
        ssl_crl ""; ssl_verify_client optional_no_ca;',
);

my $none = 'ssl_trusted_certificate ""; ssl_client_certificate "";';

$t->write_file_expand('nginx.conf', conf(map { block($_, @servers) }
	qw/http stream mail/));
$t->write_file_expand("$_.conf", conf(block($_, $none))) for keys %ports;

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
[ ca ]
default_ca = myca
[ myca ]
database = $d/index.txt
default_md = sha256
default_crl_days = 1
EOF

$t->write_file('index.txt', join("\t", 'R', stamp(1), stamp(-1), '03E9',
	'unknown', '/CN=revoked') . "\n");

foreach my $cert (['localhost', 1, 'CA:FALSE'], ['root', 1, 'CA:TRUE'],
	['revoked', 1001, 'CA:FALSE', "-CA $d/root.crt -CAkey $d/root.key"])
{
	my ($name, $serial, $constraints, $signer) = (@$cert, '');

	run_openssl($d, "req -x509 -new -days 1 -set_serial $serial "
		. "-addext basicConstraints=critical,$constraints "
		. "-config $d/openssl.conf -subj /CN=$name/ $signer "
		. "-out $d/$name.crt -keyout $d/$name.key");
}

run_openssl($d, "ca -gencrl -config $d/openssl.conf -cert $d/root.crt "
	. "-keyfile $d/root.key -out $d/root.crl");

$t->run()->plan(15);

foreach my $module (qw/http stream mail/) {
	my $p = $ports{$module};
	my $ok = qr/SUCCESS|^\* OK/;

	unlike(get($d, $module, $p), $ok, "$module, crl of the level above");
	like(get($d, $module, $p + 1), $ok, "$module, empty crl");
	like(get($d, $module, $p + 2), $ok, "$module, empty client");
	like(get($d, $module, $p + 3), qr/FAILED|^\* OK/,
		"$module, no certificates with optional_no_ca");

	like(`$Test::Nginx::NGINX -t -p $d/ -c $d/$module.conf 2>&1`,
		qr/no ssl_client_certificate or ssl_trusted_certificate for/,
		"$module, no certificates with verify on");
}

sub conf {
	return join "\n", "%%TEST_GLOBALS%%\ndaemon off;\nevents { }", @_;
}

sub block {
	my ($module, @tls) = @_;
	my $port = $ports{$module};

	return <<EOF . join('', map { <<EOF } @tls) . "}\n";
$module {
    $outer{$module}

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_verify_client on;
    ssl_client_certificate root.crt;
    ssl_trusted_certificate missing.crt;
    ssl_crl root.crl;
    ssl_dhparam missing.pem;

EOF
    server {
        listen 127.0.0.1:%%PORT_@{[$port++]}%% ssl;
        $inner{$module}
        ssl_dhparam "";
        $_
    }

EOF
}

sub get {
	my ($d, $module, $port) = @_;

	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_cert_file => "$d/revoked.crt",
		SSL_key_file => "$d/revoked.key",
		Timeout => 5) or return '';

	print $s "GET / HTTP/1.0\r\n\r\n" if $module eq 'http';

	my $r = '';
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(5);
		while (sysread($s, my $buf, 1024)) {
			$r .= $buf;
			last if $module eq 'mail';
		}
		alarm(0);
	};
	alarm(0);
	return $r;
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
