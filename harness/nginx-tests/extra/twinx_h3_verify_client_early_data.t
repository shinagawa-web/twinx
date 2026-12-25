#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    ssl_client_certificate root.crt;
    ssl_early_data on;

    add_header X-Session $ssl_session_reused always;
    add_header X-Early $ssl_early_data always;

    server {
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        ssl_verify_client on;

        location / {
            return 200 "verify:$ssl_client_verify";
        }
    }

    server {
        listen       127.0.0.1:8444 ssl;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        ssl_verify_client optional;

        location / {
            return 200 "verify:$ssl_client_verify";
        }
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
x509_extensions = ca
[ req_distinguished_name ]
[ ca ]
basicConstraints = critical,CA:TRUE
[ client ]
basicConstraints = CA:FALSE
extendedKeyUsage = clientAuth
EOF

foreach my $name ('localhost', 'root', 'alien') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

foreach my $pair (['good', 'root'], ['other', 'alien']) {
	my ($name, $ca) = @$pair;

	system('openssl req -new -newkey ec '
		. '-pkeyopt ec_paramgen_curve:prime256v1 -nodes '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.csr -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate request for $name: $!\n";

	system("openssl x509 -req -in $d/$name.csr -days 1 "
		. "-CA $d/$ca.crt -CAkey $d/$ca.key -CAcreateserial "
		. "-extfile $d/openssl.conf -extensions client "
		. "-out $d/$name.crt >>$d/openssl.out 2>&1") == 0
		or die "Can't sign certificate for $name: $!\n";
}

$t->plan(36)->run();

my %clients = map {
	$_ => { cert => $t->read_file("$_.crt"), key => $t->read_file("$_.key") }
} qw/good other/;

my $none = qr/^400 .*No required SSL certificate was sent/s;
my $bad = qr/^400 .*The SSL certificate error/s;
my $good = qr/^200 verify:SUCCESS$/;

check(8980, undef, $none, 'on, no certificate');
check(8980, 'other', $bad, 'on, certificate from another CA');
check(8980, 'good', $good, 'on, valid certificate');
check(8981, undef, qr/^200 verify:NONE$/, 'optional, no certificate');
check(8981, 'other', $bad, 'optional, certificate from another CA');
check(8981, 'good', $good, 'optional, valid certificate');

sub check {
	my ($port, $name, $like, $text) = @_;

	local $Test::Nginx::HTTP3::Client = $name && $clients{$name};

	my $s = Test::Nginx::HTTP3->new($port);
	my ($got, $tls) = answer($s, $s->new_stream({ path => '/' }));
	like($got, $like, "$text, full handshake");
	is($tls, '. -', "$text, full handshake session");

	$s->read(all => [{ type => 'NEW_TOKEN' }], wait => 0.2)
		unless @{$s->{psk_list}};

	$s = Test::Nginx::HTTP3->new($port, psk_list => $s->{psk_list},
		early_data => { path => '/' }, start_chain => 1);
	($got, $tls) = answer($s, 0);
	like($got, $like, "$text, early data");
	is($tls, 'r 1', "$text, early data session");

	$s->send_chain();
	($got, $tls) = answer($s, $s->new_stream({ path => '/' }));
	like($got, $like, "$text, resumed");
	is($tls, 'r -', "$text, resumed session");
}

sub answer {
	my ($s, $sid) = @_;

	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
	my $headers = $frame->{headers} || {};
	my $data = join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @$frames;

	return (($headers->{':status'} // 'none') . " $data",
		join ' ', map { $headers->{$_} // '-' } qw/x-session x-early/);
}

package Test::Nginx::HTTP3;

use MIME::Base64 qw/decode_base64/;

our $Client;

no warnings 'redefine';

sub parse_tls_certificate_request {
	my ($self) = @_;
	my $buf = $self->{crypto_in}[2][0][2] if $self->{crypto_in}[2][0];
	return 0 if !$buf;
	my $off = 0;

	while ($off + 4 <= length($buf)) {
		my $type = unpack("C", substr($buf, $off, 1));
		my $len = unpack("n", substr($buf, $off + 2, 2));
		my $content = substr($buf, $off + 4, $len);
		return 0 if length($content) < $len;
		if ($type == 13) {
			$self->{tlsm}{cr} = substr($buf, $off, 4) . $content;
			return 1;
		}
		$off += 4 + $len;
	}
	return 0;
}

sub tls_handshake_message {
	my ($type, $body) = @_;
	pack("C", $type) . substr(pack("N", length($body)), 1) . $body;
}

sub client_certificate {
	my ($self) = @_;
	my $cr = $self->{tlsm}{cr};
	my $context = substr($cr, 4, 1 + unpack("C", substr($cr, 4, 1)));
	my $list = '';
	if ($Client && $Client->{cert}) {
		my ($pem) = $Client->{cert} =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s;
		my $der = decode_base64($pem);
		$list = substr(pack("N", length($der)), 1) . $der . "\x00\x00";
	}
	tls_handshake_message(11,
		$context . substr(pack("N", length($list)), 1) . $list);
}

sub client_certificate_verify {
	my ($self, $hash, $transcript) = @_;
	my $content = ' ' x 64 . "TLS 1.3, client CertificateVerify\x00"
		. Crypt::Digest::digest_data($hash, $transcript);
	my $pk = Crypt::PK::ECC->new(\$Client->{key});
	my $sig = $pk->sign_message($content, 'SHA256');
	tls_handshake_message(15, "\x04\x03" . pack('n', length($sig)) . $sig);
}

sub handshake {
	my ($self) = @_;
	my $buf = '';

	$self->read_tls_message(\$buf, \&parse_tls_server_hello) or return;

	my $sh = $self->{tlsm}{sh};
	$self->{cipher} = unpack("n", substr($sh, 6 + 32 + 1, 2));

	my $extens_len = unpack("C*", substr($sh, 6 + 32 + 4, 2)) * 8
		+ unpack("C*", substr($sh, 6 + 32 + 5, 1));
	my $extens = substr($sh, 6 + 32 + 4 + 2, $extens_len);
	my $pub = ext_key_share($extens);

	my $shared_secret = $self->tls_shared_secret($pub);

	my ($hash, $hlen) = $self->{cipher} == 0x1302 ?
		('SHA384', 48) : ('SHA256', 32);

	my $psk = ext_pre_shared_key($extens);
	$self->{psk} = (defined $psk && $self->{psk_list}[$psk]) || undef;
	$self->{es_prk} = Crypt::KeyDerivation::hkdf_extract(
		$self->{psk}->{secret} || pack("x$hlen"), pack("x$hlen"), $hash);

	$self->{hs_prk} = hkdf_advance($hash, $hlen, $shared_secret,
		$self->{es_prk});

	my $digest = Crypt::Digest::digest_data($hash, $self->{tlsm}{ch}
		. $self->{tlsm}{sh});
	$self->set_traffic_keys('tls13 c hs traffic', $hash, $hlen, 2, 'w',
		$self->{hs_prk}, $digest);
	$self->set_traffic_keys('tls13 s hs traffic', $hash, $hlen, 2, 'r',
		$self->{hs_prk}, $digest);

	$self->read_tls_message(\$buf, \&parse_tls_encrypted_extensions);

	my $ee = $self->{tlsm}{ee};
	$extens_len = unpack("C*", substr($ee, 4, 1)) * 8
		+ unpack("C*", substr($ee, 5, 1));
	$extens = substr($ee, 6, $extens_len);
	$self->{tp} = ext_transport_parameters($extens);

	$self->{tlsm}{cr} = '';
	unless (keys %{$self->{psk}}) {
		$self->read_tls_message(\$buf, \&parse_tls_certificate_request);
		$self->read_tls_message(\$buf, \&parse_tls_certificate);
		$self->read_tls_message(\$buf, \&parse_tls_certificate_verify);
	}
	$self->read_tls_message(\$buf, \&parse_tls_finished);
	$self->{buf} = $buf;

	$self->{ms_prk} = hkdf_advance($hash, $hlen, pack("x$hlen"),
		$self->{hs_prk});

	my $server = $self->{tlsm}{ch} . $self->{tlsm}{sh} . $self->{tlsm}{ee}
		. $self->{tlsm}{cr} . $self->{tlsm}{cert} . $self->{tlsm}{cv}
		. $self->{tlsm}{sf};
	$digest = Crypt::Digest::digest_data($hash, $server);
	$self->set_traffic_keys('tls13 c ap traffic', $hash, $hlen, 3, 'w',
		$self->{ms_prk}, $digest);
	$self->set_traffic_keys('tls13 s ap traffic', $hash, $hlen, 3, 'r',
		$self->{ms_prk}, $digest);

	my $client = '';
	if (length $self->{tlsm}{cr}) {
		$client = $self->client_certificate();
		$client .= $self->client_certificate_verify($hash, $server . $client)
			if $Client && $Client->{cert};
	}

	my $finished = tls13_finished($hash, $hlen, $self->{keys}[2]{w}{prk},
		Crypt::Digest::digest_data($hash, $server . $client));

	$self->{tlsm}{cf} = $finished;

	$self->{rms_prk} = hkdf_expand_label("tls13 res master", $hash, $hlen,
		$self->{ms_prk},
		Crypt::Digest::digest_data($hash, $server . $client . $finished));

	$self->raw_write(build_crypto($client . $finished), 2);
}

1;
