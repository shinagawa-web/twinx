#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_ssl socket_ssl/)
	->has_daemon('openssl');

plan(skip_all => 'no Linux KTLS') unless -r '/proc/net/tls_stat';

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    server {
        listen      127.0.0.1:8443 ssl;
        proxy_pass  127.0.0.1:8081;
        ssl_conf_command Options KTLS;
    }

    server {
        listen      127.0.0.1:8444 ssl;
        proxy_pass  127.0.0.1:8081;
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

my @cases = (
	['TLSv1_2', 'ECDHE-RSA-AES128-GCM-SHA256', undef, 'TLS 1.2 AES-128-GCM'],
	['TLSv1_2', 'ECDHE-RSA-CHACHA20-POLY1305', undef, 'TLS 1.2 ChaCha20'],
	['TLSv1_3', undef, 'TLS_AES_256_GCM_SHA384', 'TLS 1.3 AES-256-GCM'],
	['TLSv1_3', undef, 'TLS_CHACHA20_POLY1305_SHA256', 'TLS 1.3 ChaCha20'],
);

$t->run_daemon(\&echo_daemon);
$t->try_run('no ssl_conf_command')->plan(6 * @cases);
$t->waitforsocket('127.0.0.1:' . port(8081));

my $payload = join('', map { sprintf('%07d', $_) } 1 .. 20000);

for my $case (@cases) {
	my ($version, $cipher, $suite, $name) = @$case;

	my $before = tls_stat();
	my ($answer, $open) = echo(8443, $version, $cipher, $suite);
	my $after = settle($before);

	ok(defined $answer && $answer eq $payload, "$name ktls answer");
	cmp_ok(delta($before, $after, 'TlsTxSw'), '>', 0, "$name TlsTxSw rose");
	cmp_ok(delta($before, $after, 'TlsRxSw'), '>', 0, "$name TlsRxSw rose");
	cmp_ok(delta($before, $open, 'TlsCurrTxSw'), '>', 0,
		"$name TlsCurrTxSw while open");

	$before = tls_stat();
	my ($panswer) = echo(8444, $version, $cipher, $suite);
	$after = settle($before);

	ok(defined $panswer && $panswer eq $payload, "$name plain answer");
	is(join(',', map { delta($before, $after, $_) }
		qw/TlsTxSw TlsRxSw/), '0,0', "$name no KTLS counters");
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

sub echo {
	my ($port, $version, $cipher, $suite) = @_;
	my %options = (
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => $version,
	);
	$options{SSL_cipher_list} = $cipher if defined $cipher;
	$options{SSL_ciphersuites} = $suite if defined $suite;
	my $s = IO::Socket::SSL->new(%options) or return (undef, tls_stat());

	my $answer = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	my $done = eval {
		alarm(8);
		for (my $off = 0; $off < length $payload; $off += 8192) {
			my $chunk = substr($payload, $off, 8192);
			my $sent = 0;
			while ($sent < length $chunk) {
				my $n = $s->syswrite($chunk, length($chunk) - $sent, $sent);
				return 0 unless $n;
				$sent += $n;
			}
			my $want = length($answer) + length $chunk;
			while (length $answer < $want) {
				my $n = $s->sysread($answer, $want - length $answer,
					length $answer);
				return 0 unless $n;
			}
		}
		1;
	};
	alarm(0);
	my $open = tls_stat();
	close $s;
	return ($done ? $answer : undef, $open);
}

sub echo_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		while (1) {
			my $n = $client->sysread(my $buf, 65536);
			last unless $n;
			my $off = 0;
			while ($off < $n) {
				my $w = $client->syswrite($buf, $n - $off, $off);
				last unless $w;
				$off += $w;
			}
		}
		close $client;
	}
}
