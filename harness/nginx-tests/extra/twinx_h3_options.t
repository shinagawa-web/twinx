#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: HTTP/3 and QUIC options
# that twinx does not accept yet. Each row of the table below is one option:
# a server of its own on a QUIC port that sets it, and what an HTTP/3 client
# sees there. "http3 off" with "http3_hq on" makes nginx choose the hq-interop
# ALPN instead of h3. http3_max_concurrent_streams and
# quic_active_connection_id_limit are sent to the client as the QUIC
# transport parameters initial_max_streams_bidi and active_connection_id_limit.
# quic_gso and quic_host_key change nothing in the answers this client sees:
# their rows show the same answer as a server without them (quic_host_key
# keys the stateless reset and address validation tokens, which this test
# does not check). The same file runs on nginx and on twinx, and each answer
# must be what nginx gives.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

# A row: the directives of its server, the ALPN nginx chooses, the transport
# parameters it sends (by id), and whether an h3 request gets 200.
my @rows = (
	{ name => 'default', conf => '', alpn => 'h3',
		tp => { 0x08 => 128, 0x0e => 2 }, get => 1 },
	{ name => 'http3 off, http3_hq on',
		conf => 'http3 off; http3_hq on;', alpn => 'hq-interop' },
	{ name => 'http3_hq on', conf => 'http3_hq on;', alpn => 'h3', get => 1 },
	{ name => 'http3_max_concurrent_streams',
		conf => 'http3_max_concurrent_streams 10;', alpn => 'h3',
		tp => { 0x08 => 10 }, get => 1 },
	{ name => 'quic_active_connection_id_limit',
		conf => 'quic_active_connection_id_limit 5;', alpn => 'h3',
		tp => { 0x0e => 5 }, get => 1 },
	{ name => 'quic_gso', conf => 'quic_gso on;', alpn => 'h3', get => 1 },
	{ name => 'quic_host_key', conf => 'quic_host_key host.key;',
		alpn => 'h3', get => 1 },
);

my $servers = '';
my $port = 8980;
for my $row (@rows) {
	$row->{port} = $port;
	$servers .= <<"EOF";
    server {
        listen       127.0.0.1:%%PORT_${port}_UDP%% quic;
        server_name  localhost;
        $row->{conf}

        location / {
            return 200 "$row->{name}";
        }
    }

EOF
	$port++;
}

my $t = Test::Nginx->new()->has(qw/http http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

$servers}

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

$t->write_file('host.key', 'x' x 32);

my $plan = 0;
for my $row (@rows) {
	$plan += 1 + keys(%{$row->{tp} || {}}) + ($row->{get} ? 2 : 0);
}

$t->plan($plan)->run();

###############################################################################

for my $row (@rows) {
	my $s = Test::Nginx::HTTP3->new($row->{port});

	is($s && alpn($s->{tlsm}{ee}), $row->{alpn}, "$row->{name} alpn");

	my $tp = $s ? params($s->{tp}) : {};
	for my $id (sort keys %{$row->{tp} || {}}) {
		is($tp->{$id}, $row->{tp}{$id},
			sprintf("%s transport parameter 0x%02x", $row->{name}, $id));
	}

	next unless $row->{get};

	my ($status, $body);
	if ($s) {
		my $sid = $s->new_stream({ path => '/' });
		my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
		my ($frame) = grep { $_->{type} eq "HEADERS" } @$frames;
		$status = $frame->{headers}{':status'};
		$body = join '', map { $_->{data} }
			grep { $_->{type} eq "DATA" } @$frames;
	}
	is($status, 200, "$row->{name} status");
	is($body, $row->{name}, "$row->{name} body");
}

###############################################################################

# The protocol in the ALPN extension of the server's EncryptedExtensions.

sub alpn {
	my ($ee) = @_;
	return undef unless defined $ee && length($ee) > 6;
	my $extens = substr($ee, 6, unpack("n", substr($ee, 4, 2)));
	my $offset = 0;
	while ($offset + 4 <= length($extens)) {
		my ($type, $len) = unpack("n2", substr($extens, $offset, 4));
		if ($type == 16) {
			my $plen = unpack("C", substr($extens, $offset + 6, 1));
			return substr($extens, $offset + 7, $plen);
		}
		$offset += 4 + $len;
	}
	return undef;
}

# The transport parameters as id => value, the values read as integers.

sub params {
	my ($buf) = @_;
	my %tp;
	return \%tp unless defined $buf;
	while (length($buf)) {
		my ($ilen, $id) = Test::Nginx::HTTP3::parse_int($buf) or last;
		$buf = substr($buf, $ilen);
		my ($llen, $len) = Test::Nginx::HTTP3::parse_int($buf) or last;
		my $val = substr($buf, $llen, $len);
		$buf = substr($buf, $llen + $len);
		my (undef, $n) = Test::Nginx::HTTP3::parse_int($val);
		$tp{$id} = $n;
	}
	return \%tp;
}

###############################################################################
