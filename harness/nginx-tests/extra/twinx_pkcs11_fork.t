#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Socket::SSL; };
plan(skip_all => 'IO::Socket::SSL not installed') if $@;

my $t = Test::Nginx->new()
	->has(qw/stream stream_ssl stream_return stream_map openssl:3/)
	->has_daemon('openssl')->has_daemon('softhsm2-util');

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon on;

env SOFTHSM2_CONF;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $server_port $k {
        default  "store:pkcs11:token=NginxZero;object=nx_key_0";
    }

    ssl_password_file pin.txt;

    server {
        listen       127.0.0.1:8080;
        return "$pid first";
    }

    server {
        listen       127.0.0.1:8081 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key $k;
        return "variable first";
    }

    server {
        listen       127.0.0.1:8082 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key "store:pkcs11:token=NginxZero;object=nx_key_0";
        return "store first";
    }

    server {
        listen       127.0.0.1:8083 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key "engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_0";
        return "engine first";
    }
}

EOF

$t->write_file_expand('nginx.conf', $conf);

my ($module) = grep { -e } map { "$_/libsofthsm2.so" } (
	'/usr/lib/softhsm',
	'/usr/local/lib/softhsm',
	'/opt/local/lib/softhsm',
	'/lib64',
	split /:/, $ENV{TEST_NGINX_SOFTHSM} || ''
);

plan(skip_all => "libsofthsm2.so not found") unless $module;

$t->write_file('openssl.conf', <<EOF);
openssl_conf = openssl_def

[openssl_def]
providers = provider_sect
engines = engine_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
pkcs11-module-path = $module
pkcs11-module-cache-pins = cache
pkcs11-module-quirks = no-deinit no-operation-state
activate = 1

[engine_sect]
pkcs11 = pkcs11_engine

[pkcs11_engine]
engine_id = pkcs11
MODULE_PATH = $module
init = 1
PIN = 1234

[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

$t->write_file('softhsm2.conf', <<EOF);
directories.tokendir = $d/tokens/
objectstore.backend = file
library.reset_on_fork = true
EOF

mkdir($d . '/tokens');

$ENV{SOFTHSM2_CONF} = "$d/softhsm2.conf";
$ENV{OPENSSL_CONF} = "$d/openssl.conf";

system('softhsm2-util --init-token --slot 0 --label NginxZero '
	. '--pin 1234 --so-pin 1234 '
	. ">>$d/openssl.out 2>&1");

system("openssl genrsa -out $d/localhost.key 2048 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create private key: $!\n";

system("softhsm2-util --import $d/localhost.key --id 00 --label nx_key_0 "
	. '--token NginxZero --pin 1234 '
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't import private key: $!\n";

system('openssl req -x509 -new '
	. "-subj /CN=localhost/ -out $d/localhost.crt -text -passin pass:1234 "
	. '-key "pkcs11:token=NginxZero;object=nx_key_0" '
	. ">>$d/openssl.out 2>&1") == 0
	or plan(skip_all => "missing pkcs11-provider");

$t->write_file('pin.txt', '1234');

$t->run()->plan(7);

###############################################################################

is(tls_line(8081), 'variable first', 'first handshake, variable key');
is(tls_line(8082), 'store first', 'store key');
is(tls_line(8083), 'engine first', 'engine key');

$conf =~ s/first"/second"/g;
$t->write_file_expand('nginx.conf', $conf);

is(reload($t), 'second', 'reload with daemon on');

is(tls_line(8081), 'variable second', 'first handshake after reload');
is(tls_line(8082), 'store second', 'store key after reload');
is(tls_line(8083), 'engine second', 'engine key after reload');

###############################################################################

sub reload {
	my ($t) = @_;
	my ($old) = answer();
	return 'no answer before reload' unless $old;

	kill 'HUP', $t->read_file('nginx.pid') =~ /(\d+)/;

	my $line = '';

	for (1 .. 100) {
		(my $pid, $line) = answer();
		last if $line eq 'second' && $pid != $old;
		select undef, undef, undef, 0.1;
	}

	for (1 .. 100) {
		return $line unless kill 0, $old;
		select undef, undef, undef, 0.1;
	}

	return "old worker $old still runs";
}

sub answer {
	my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080));
	my $line = $s ? $s->getline() // '' : '';
	return $line =~ /^(\d+) (\w+)$/ ? ($1, $2) : (0, '');
}

sub tls_line {
	my ($port) = @_;
	my $line;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		my $s = IO::Socket::SSL->new(
			PeerAddr => '127.0.0.1:' . port($port),
			SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		) or die "$IO::Socket::SSL::SSL_ERROR\n";
		$line = $s->getline();
		alarm(0);
	};
	alarm(0);

	return $line;
}

###############################################################################
