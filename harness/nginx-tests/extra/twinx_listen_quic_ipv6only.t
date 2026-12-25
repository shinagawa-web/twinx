#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::IP;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

IO::Socket::IP->new(Proto => 'udp', LocalHost => '::1', LocalPort => 0)
	or plan(skip_all => 'no IPv6');

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has_daemon('openssl')->plan(9);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       %%PORT_8980_UDP%%;
        listen       [::]:%%PORT_8980_UDP%%;
        listen       [::]:%%PORT_8980_UDP%% quic ipv6only=off;
        listen       [::]:%%PORT_8981_UDP%% ipv6only=off;
        listen       [::]:%%PORT_8981_UDP%% quic;
        listen       [::]:%%PORT_8982_UDP%% quic ipv6only=off;
        server_name  localhost;

        location / {
            return 200 "$server_addr $remote_addr";
        }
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

port($_, socket => 1)->close() for 8980, 8981;

$t->run();

my $mapped = '::ffff:127.0.0.1 ::ffff:127.0.0.1';

is(quic('127.0.0.1', 8980), 'yes', 'quic off beside tcp on, quic over IPv4');
is(quic('::1', 8980), 'yes', 'quic off beside tcp on, quic over IPv6');
is(tcp(8980), '127.0.0.1 127.0.0.1', 'quic off beside tcp on, tcp over IPv4');
is(h3(8980), $mapped, 'quic off beside tcp on, request over IPv4');
is(quic('127.0.0.1', 8981), 'no', 'tcp off beside quic on, quic over IPv4');
is(quic('::1', 8981), 'yes', 'tcp off beside quic on, quic over IPv6');
is(tcp(8981), $mapped, 'tcp off beside quic on, tcp over IPv4');
is(quic('127.0.0.1', 8982), 'yes', 'quic off alone, quic over IPv4');
is(h3(8982), $mapped, 'quic off alone, request over IPv4');

sub quic {
	my ($host, $port) = @_;
	my $s = IO::Socket::IP->new(
		Proto => 'udp',
		PeerHost => $host,
		PeerPort => port($port, udp => 1)
	) or return 'no socket';
	my $packet = "\xc0" . pack('N', 0x1a2a3a4a)
		. "\x08" . 'd' x 8 . "\x08" . 's' x 8;
	$s->syswrite($packet . "\0" x (1250 - length $packet));
	return 'no' unless IO::Select->new($s)->can_read(2);
	return $s->sysread(my $got, 2000) ? 'yes' : 'no';
}

sub tcp {
	my ($port) = @_;
	my $s = IO::Socket::IP->new(
		Proto => 'tcp',
		PeerHost => '127.0.0.1',
		PeerPort => port($port, udp => 1)
	) or return 'refused';
	my $r = http_get('/', socket => $s) // '';
	return $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : $r;
}

sub h3 {
	my ($port) = @_;
	require Test::Nginx::HTTP3;
	return 'no answer' if quic('127.0.0.1', $port) ne 'yes';
	my $s = Test::Nginx::HTTP3->new($port);
	my $frames = $s->read(all => [{ sid => $s->new_stream(), fin => 1 }]);
	my ($data) = grep { $_->{type} eq 'DATA' } @$frames;
	return $data ? $data->{data} : 'no data';
}
