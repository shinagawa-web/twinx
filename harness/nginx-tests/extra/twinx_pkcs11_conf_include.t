#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_ssl stream_return openssl:3/)
	->has_daemon('openssl')->has_daemon('softhsm2-util');

my ($module) = grep { -e } map { "$_/libsofthsm2.so" } (
	'/usr/lib/softhsm',
	'/usr/local/lib/softhsm',
	'/opt/local/lib/softhsm',
	'/lib64',
	split /:/, $ENV{TEST_NGINX_SOFTHSM} || ''
);

plan(skip_all => "libsofthsm2.so not found") unless $module;

my $d = $t->testdir();

my $head = <<EOF;
openssl_conf = openssl_def

[openssl_def]
engines = engine_sect
providers = provider_sect

[engine_sect]
pkcs11 = pkcs11_engine

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

EOF

my $keys = <<EOF;
[pkcs11_engine]
engine_id = pkcs11
MODULE_PATH = $module
init = 1
PIN = 1234

[pkcs11_sect]
pkcs11-module-path = $module
pkcs11-module-token-pin = 1234
pkcs11-module-quirks = no-deinit no-operation-state
activate = 1
EOF

mkdir("$d/$_") for qw/tokens cnf conf txt/;

$t->write_file('whole.conf', $head . $keys);
$t->write_file($_, $keys) for qw!keys.inc cnf/keys.cnf conf/keys.CONF txt/keys.txt!;

$t->write_file('softhsm2.conf', <<EOF);
directories.tokendir = $d/tokens/
objectstore.backend = file
EOF

$ENV{SOFTHSM2_CONF} = "$d/softhsm2.conf";
$ENV{OPENSSL_CONF} = "$d/whole.conf";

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

$t->write_file('req.conf', <<EOF);
[ req ]
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system("openssl req -x509 -new -config $d/req.conf -subj /CN=localhost/ "
	. "-key $d/localhost.key -out $d/localhost.crt "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

my $engine = 'engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_0';
my $store = 'store:pkcs11:token=NginxZero;object=nx_key_0';

plan(skip_all => 'missing engine') if checked($t, $engine, $keys) ne 'ok';
plan(skip_all => 'missing pkcs11-provider')
	if checked($t, $store, $keys) ne 'ok';

$t->plan(16);

###############################################################################

for my $key ($engine, $store) {
	my ($kind) = $key =~ /^(\w+)/;

	is(checked($t, $key, ".include $d/keys.inc\n"), 'ok', "$kind file");
	is(checked($t, $key, ".include = $d/keys.inc\n"), 'ok',
		"$kind file with equal sign");
	is(checked($t, $key, ".include $d/cnf\n"), 'ok', "$kind directory");
	is(checked($t, $key, ".include = $d/conf\n"), 'ok',
		"$kind directory with equal sign");
	is(checked($t, $key, ".include $d/txt\n"), 'failed',
		"$kind other names in a directory");
	is(checked($t, $key, ".include $d/none\n$keys"), 'ok',
		"$kind missing file");
	is(checked($t, $key, ".include keys.inc\n", $d), 'ok',
		"$kind OPENSSL_CONF_INCLUDE");
	is(checked($t, $key, ".pragma = includedir:$d\n.include keys.inc\n"), 'ok',
		"$kind includedir");
}

###############################################################################

sub checked {
	my ($t, $key, $conf, $dir) = @_;
	my $d = $t->testdir();

	$t->write_file('openssl.conf', $head . $conf);
	$t->write_file_expand('nginx.conf', <<EOF);
%%TEST_GLOBALS%%
env SOFTHSM2_CONF;
events { }
stream {
    server {
        listen 127.0.0.1:8080 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key "$key";
        return "x";
    }
}
EOF

	local $ENV{OPENSSL_CONF} = "$d/openssl.conf";
	local $ENV{OPENSSL_CONF_INCLUDE} = $dir // '';
	delete $ENV{OPENSSL_CONF_INCLUDE} unless defined $dir;

	my $status = system("$Test::Nginx::NGINX -p $d/ -c nginx.conf "
		. "-e error.log -t >$d/test.out 2>&1");

	return 'ok' if $status == 0;
	return $t->read_file('test.out') =~ /cannot load certificate key/
		? 'failed' : "status $status: " . $t->read_file('test.out');
}

###############################################################################
