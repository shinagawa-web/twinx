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

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  first.example;
        keepalive_timeout 7500ms;

        location / {
            keepalive_timeout 3s;
            return 200;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  second.example;
        keepalive_timeout 9s;
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;
    }

    server {
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  localhost;
        keepalive_timeout 500ms;

        location / {
            return 200;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8983_UDP%% quic;
        server_name  localhost;
        keepalive_timeout 0;

        location / {
            return 200;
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

$t->plan(6)->run();

is(announced(8980, 'first.example'), 7500, 'keepalive_timeout announced');
is(announced(8980, 'second.example'), 7500, 'default server value for another name');
is(announced(8981, 'localhost'), 75000, 'default keepalive_timeout announced');

my $s = Test::Nginx::HTTP3->new(8982);
is(status($s), 200, 'request before the idle timeout');
select undef, undef, undef, 1;
is(status($s), undef, 'connection gone after the idle timeout');

is(status(Test::Nginx::HTTP3->new(8983)), undef, 'keepalive_timeout 0 serves no request');

sub status {
	my ($s) = @_;
	return unless $s;
	my $frames = $s->read(all => [{ sid => $s->new_stream(), fin => 1 }], wait => 0.4);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}->{':status'};
}

sub announced {
	my ($port, $name) = @_;
	my $s = Test::Nginx::HTTP3->new($port, sni => $name);
	my $tp = $s->{tp};
	while (length $tp) {
		(my $id, $tp) = varint($tp);
		(my $length, $tp) = varint($tp);
		return (varint($tp))[0] if $id == 0;
		$tp = substr($tp, $length);
	}
	return;
}

sub varint {
	my ($buf) = @_;
	my $length = 1 << (ord($buf) >> 6);
	my ($value, @rest) = unpack("C$length", $buf);
	$value &= 0x3f;
	$value = $value * 256 + $_ for @rest;
	return ($value, substr($buf, $length));
}
