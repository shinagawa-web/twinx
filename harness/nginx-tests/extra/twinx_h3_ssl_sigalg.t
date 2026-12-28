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

    ssl_client_certificate root.crt;
    ssl_verify_client optional;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        ssl_certificate rsa.crt;
        ssl_certificate_key rsa.key;

        return 200 "$ssl_sigalg:$ssl_client_sigalg:$ssl_session_reused";
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        ssl_certificate ec.crt;
        ssl_certificate_key ec.key;

        return 200 "$ssl_sigalg:$ssl_client_sigalg:$ssl_session_reused";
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
EOF

foreach my $name ('rsa', 'ec', 'root') {
	my $key = $name eq 'rsa' ? 'rsa'
		: 'ec -pkeyopt ec_paramgen_curve:prime256v1';

	system("openssl req -x509 -new -newkey $key -nodes "
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->plan(6)->run();

my $client = { cert => $t->read_file('root.crt'),
	key => $t->read_file('root.key') };

my ($rsa, $ec) = ('rsa_pss_rsae_sha256', 'ecdsa_secp256r1_sha256');

my $s = connection(8980);
is(get($s), "$rsa\::.", 'rsa, no client certificate');
is(get(connection(8980, $client)), "$rsa:$ec:.", 'rsa, client certificate');
is(get(connection(8981)), "$ec\::.", 'ec, no client certificate');

my $c = connection(8981, $client);
is(get($c), "$ec:$ec:.", 'ec, client certificate');
is(get($c), "$ec:$ec:.", 'ec, client certificate, next request');

is(get(Test::Nginx::HTTP3->new(8980, psk_list => $s->{psk_list})), '::r',
	'resumed');

sub connection {
	my ($port, $cert) = @_;
	local $Test::Nginx::HTTP3::Client = $cert;
	return Test::Nginx::HTTP3->new($port);
}

sub get {
	my ($s) = @_;
	my $sid = $s->new_stream({ path => '/' });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	return join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @$frames;
}

package Test::Nginx::HTTP3;

use MIME::Base64 qw/decode_base64/;

our $Client;
my $handshake;

BEGIN { $handshake = \&handshake; }

no warnings 'redefine';

sub build_tlsext_sigalgs {
	my $sigalgs = pack('n*', (@_ + 1) * 2, @_, 0x0403);
	pack('n2', 13, length($sigalgs)) . $sigalgs;
}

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
	return $handshake->($self) if keys %{$self->{psk}};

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

	$self->{psk} = undef;
	$self->{es_prk} = Crypt::KeyDerivation::hkdf_extract(
		pack("x$hlen"), pack("x$hlen"), $hash);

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
	$self->read_tls_message(\$buf, \&parse_tls_certificate_request);
	$self->read_tls_message(\$buf, \&parse_tls_certificate);
	$self->read_tls_message(\$buf, \&parse_tls_certificate_verify);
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
