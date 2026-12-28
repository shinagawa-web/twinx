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
	->has(qw/stream stream_ssl stream_return/)
	->has_daemon('openssl')->has_daemon('softhsm2-util');

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

env SOFTHSM2_CONF;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8080;
        return "first";
    }

    server {
        listen       127.0.0.1:8081 ssl;
        ssl_certificate nx_key_0.crt;
        ssl_certificate_key "engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_0";
        return "one first";
    }

    server {
        listen       127.0.0.1:8082 ssl;
        ssl_certificate nx_key_1.crt;
        ssl_certificate_key "engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_1";
        return "two first";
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
engines = engine_sect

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

foreach my $n (0, 1) {
	my $name = "nx_key_$n";

	system("openssl genrsa -out $d/$name.key 2048 "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create private key: $!\n";

	system("softhsm2-util --import $d/$name.key --id 0$n --label $name "
		. '--token NginxZero --pin 1234 '
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't import private key: $!\n";

	system('openssl req -x509 -new '
		. "-subj /CN=$name/ -out $d/$name.crt -engine pkcs11 "
		. "-keyform engine -key 'pkcs11:token=NginxZero;object=$name' "
		. ">>$d/openssl.out 2>&1") == 0
		or plan(skip_all => "missing engine");
}

$t->run()->plan(5);

###############################################################################

is(tls_line(8082), 'two first', 'second key first in a worker');
is(tls_line(8081), 'one first', 'first key');

$conf =~ s/first"/second"/g;
$t->write_file_expand('nginx.conf', $conf);

is(reload($t), 'second', 'reload with daemon off');

is(tls_line(8082), 'two second', 'second key after reload');
is(tls_line(8081), 'one second', 'first key after reload');

###############################################################################

sub reload {
	my ($t) = @_;
	my $line = '';

	kill 'HUP', $t->read_file('nginx.pid') =~ /(\d+)/;

	for (1 .. 50) {
		my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080));
		$line = $s ? $s->getline() // '' : '';
		last if $line eq 'second';
		select undef, undef, undef, 0.1;
	}

	wait_old_worker($t) if $line eq 'second';

	return $line;
}

sub wait_old_worker {
	my ($t) = @_;

	for (1 .. 100) {
		last if $t->read_file('error.log')
			=~ /worker process \d+ exited with code 0/;
		select undef, undef, undef, 0.05;
	}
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
