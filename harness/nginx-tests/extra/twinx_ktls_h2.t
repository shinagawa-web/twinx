#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2 socket_ssl_alpn/)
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
    sendfile on;
    http2 on;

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

my $big = join('', map { sprintf('%07d', $_) } 1 .. 80000);
$t->write_file('big.html', $big);
$t->write_file('index.html', 'SEE-THIS');

$t->try_run('no ssl_conf_command')->plan(8);

for ([8443, 'ktls'], [8444, 'no ktls']) {
	my ($port, $name) = @$_;

	my $before = tls_stat();
	my ($body, $small) = fetch($port);
	my $after = settle($before);

	ok($body eq $big, "$name large body in a small window");
	is($small, 'SEE-THIS', "$name request after the large body");
	is(delta($before, $after, 'TlsDecryptError'), 0, "$name TlsDecryptError");

	my @rose = map { delta($before, $after, $_) } qw/TlsTxSw TlsRxSw/;
	ok(2 == grep({ $port == 8443 ? $_ > 0 : $_ == 0 } @rose),
		"$name counters") or diag("TlsTxSw TlsRxSw: @rose");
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
	my ($port) = @_;
	my $s = Test::Nginx::HTTP2->new(port($port), SSL => 1, alpn => 'h2');
	return ('', '') unless $s;

	# every window update is a record that the kernel reads

	my $window = 20000;
	$s->h2_settings(0, 0x4 => $window);
	my $sid = $s->new_stream({ path => '/big.html' });
	my $body = '';

	while (length $body < length $big) {
		my $want = length($big) - length($body);
		$want = $window if $want > $window;
		my $part = data($s, [{ sid => $sid, length => $want }]);
		last if length $part < $want;
		$body .= $part;
		$s->h2_window($want);
		$s->h2_window($want, $sid);
	}

	$sid = $s->new_stream({ path => '/index.html' });
	my $small = data($s, [{ sid => $sid, fin => 1 }]);
	$s->{socket}->close();
	return ($body, $small);
}

sub data {
	my ($s, $all) = @_;
	return join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @{$s->read(all => $all)};
}
