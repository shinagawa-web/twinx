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
	{ name => 'quic_gso', conf => 'quic_gso on;', alpn => 'h3', get => 1,
		large => 1 },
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

        location /large {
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

my $large = join '', map { sprintf "%09d\n", $_ } 1 .. 30000;
$t->write_file('large', $large);

my $plan = 0;
for my $row (@rows) {
	$plan += 1 + keys(%{$row->{tp} || {}}) + ($row->{get} ? 2 : 0)
		+ ($row->{large} ? 1 : 0);
}

$t->plan($plan)->run();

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

	next unless $row->{large};

	$s = Test::Nginx::HTTP3->new($row->{port}, opts => { 5 => 1048576 });
	$body = $s ? get_body($s, '/large', 2) : '';
	ok($body eq $large, "$row->{name} large body in 2 s");
}

sub get_body {
	my ($s, $path, $limit) = @_;
	bless $s, 'RareAcks';
	my $frames = eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm($limit);
		my $sid = $s->new_stream({ path => $path });
		my $got = $s->read(all => [{ sid => $sid, fin => 1 }]);
		alarm(0);
		$got;
	};
	alarm(0);
	return join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @{$frames || []};
}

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

package RareAcks;

use parent -norequire, 'Test::Nginx::HTTP3';

sub handle_frames {
	my ($self, @args) = @_;
	$self->{send_ack} = ++$self->{packets} % 8 == 0;
	return $self->SUPER::handle_frames(@args);
}
