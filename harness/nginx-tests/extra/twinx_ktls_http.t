#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no Linux KTLS') unless -r '/proc/net/tls_stat';

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    sendfile on;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;
        ssl_conf_command Options KTLS;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  localhost;
    }
}

EOF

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
	or die "Can't create certificate for localhost: $!\n";

my $big = join('', map { sprintf('%07d', $_) } 1 .. 40000);
$t->write_file('big.html', $big);
$t->write_file('index.html', 'SEE-THIS');

my @cases = (
	['TLSv1_2', 'ECDHE-RSA-AES128-GCM-SHA256', undef, 'TLS 1.2 AES-128-GCM'],
	['TLSv1_2', 'ECDHE-RSA-CHACHA20-POLY1305', undef, 'TLS 1.2 ChaCha20'],
	['TLSv1_3', undef, 'TLS_AES_256_GCM_SHA384', 'TLS 1.3 AES-256-GCM'],
	['TLSv1_3', undef, 'TLS_CHACHA20_POLY1305_SHA256', 'TLS 1.3 ChaCha20'],
);

$t->try_run('no ssl_conf_command')->plan(10 * @cases);

for my $case (@cases) {
	my ($version, $cipher, $suite, $name) = @$case;

	my $before = tls_stat();
	my ($small, $body, $open, $again) = fetch(8443, $version, $cipher, $suite);
	my $after = settle($before);

	is($small, 'SEE-THIS', "$name ktls small body");
	ok(defined $body && $body eq $big, "$name ktls big body");
	is($again, 'SEE-THIS', "$name ktls request after the big body");
	is(delta($before, $after, 'TlsDecryptError'), 0, "$name TlsDecryptError");
	cmp_ok(delta($before, $after, 'TlsTxSw'), '>', 0, "$name TlsTxSw rose");
	cmp_ok(delta($before, $after, 'TlsRxSw'), '>', 0, "$name TlsRxSw rose");
	cmp_ok(delta($before, $open, 'TlsCurrTxSw'), '>', 0,
		"$name TlsCurrTxSw while open");
	cmp_ok(delta($before, $open, 'TlsCurrRxSw'), '>', 0,
		"$name TlsCurrRxSw while open");

	$before = tls_stat();
	my ($psmall, $pbody) = fetch(8444, $version, $cipher, $suite);
	$after = settle($before);

	ok(defined $pbody && defined $body && $pbody eq $body
		&& $psmall eq $small, "$name responses identical");
	is(join(',', map { delta($before, $after, $_) }
		qw/TlsTxSw TlsRxSw/), '0,0', "$name no KTLS counters still");
}

sub tls_stat {
	my %stat;
	open my $fh, '<', '/proc/net/tls_stat' or return \%stat;
	while (<$fh>) {
		$stat{$1} = $2 if /^(\w+)\s+(\d+)/;
	}
	close $fh;
	return \%stat;
}

sub delta {
	my ($before, $after, $key) = @_;
	return ($after->{$key} // 0) - ($before->{$key} // 0);
}

sub settle {
	my ($before) = @_;
	my $stat = tls_stat();
	for (1 .. 50) {
		last if delta($before, $stat, 'TlsCurrTxSw') <= 0
			&& delta($before, $stat, 'TlsCurrRxSw') <= 0;
		select undef, undef, undef, 0.1;
		$stat = tls_stat();
	}
	return $stat;
}

sub fetch {
	my ($port, $version, $cipher, $suite) = @_;
	my %options = (
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => $version,
	);
	$options{SSL_cipher_list} = $cipher if defined $cipher;
	$options{SSL_ciphersuites} = $suite if defined $suite;
	my $s = IO::Socket::SSL->new(%options)
		or return ("connect failed: $IO::Socket::SSL::SSL_ERROR");

	my $small = request($s, '/index.html');
	my $body = request($s, '/big.html');
	my $open = tls_stat();
	my $again = request($s, '/index.html');
	close $s;
	return ($small, $body, $open, $again);
}

sub request {
	my ($s, $uri) = @_;
	print $s "GET $uri HTTP/1.1\r\nHost: localhost\r\n\r\n";
	my $buf = '';
	my ($head, $length);
	local $SIG{ALRM} = sub { die "timeout\n" };
	my $body = eval {
		alarm(8);
		while (1) {
			if (!defined $head && $buf =~ /\r\n\r\n/) {
				($head, $buf) = split /\r\n\r\n/, $buf, 2;
				($length) = $head =~ /^Content-Length:\s*(\d+)/mi;
				return undef unless defined $length;
			}
			return substr($buf, 0, $length)
				if defined $head && length($buf) >= $length;
			my $n = $s->sysread($buf, 65536, length $buf);
			return undef unless $n;
		}
	};
	alarm(0);
	return $body;
}
