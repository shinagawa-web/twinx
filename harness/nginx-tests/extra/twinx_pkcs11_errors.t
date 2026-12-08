#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use POSIX qw/ WNOHANG /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Socket::SSL; };
plan(skip_all => 'IO::Socket::SSL not installed') if $@;

my $t = Test::Nginx->new()
	->has(qw/stream stream_ssl stream_return stream_map openssl:3/)
	->has_daemon('openssl')->has_daemon('softhsm2-util');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

env SOFTHSM2_CONF;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $server_port $k {
        %%PORT_8091%%  "engine:nosuch:id";
        %%PORT_8092%%  "store:nosuch:x";
        %%PORT_8093%%  "store:pkcs11:token=NginxZero;object=nx_key_0;pin-value=9999";
        %%PORT_8094%%  "store:pkcs11:token=NoSuch;object=nx_key_0;pin-value=1234";
        %%PORT_8095%%  "store:pkcs11:token=NginxZero;object=nosuch;pin-value=1234";
        default        "store:pkcs11:token=NginxZero;object=nx_key_0";
    }

    server {
        listen       127.0.0.1:8090 ssl;
        listen       127.0.0.1:8091 ssl;
        listen       127.0.0.1:8092 ssl;
        listen       127.0.0.1:8093 ssl;
        listen       127.0.0.1:8094 ssl;
        listen       127.0.0.1:8095 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key $k;
        ssl_password_file pin.txt;
        return "stream ok";
    }
}

EOF

my $libsofthsm2_path;
my @so_paths = (
	'/usr/lib/softhsm',
	'/usr/local/lib/softhsm',
	'/opt/local/lib/softhsm',
	'/lib64',
	split /:/, $ENV{TEST_NGINX_SOFTHSM} || ''
);

for my $so_path (@so_paths) {
	$so_path .= '/libsofthsm2.so';
	if (-e $so_path) {
		$libsofthsm2_path = $so_path;
		last;
	}
};

plan(skip_all => "libsofthsm2.so not found") unless $libsofthsm2_path;

my $openssl_conf = <<EOF;
openssl_conf = openssl_def

[openssl_def]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
pkcs11-module-path = $libsofthsm2_path
pkcs11-module-cache-pins = cache
pkcs11-module-quirks = no-deinit no-operation-state
activate = 1

[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

$t->write_file('openssl.conf', $openssl_conf);

my $off = $openssl_conf;
$off =~ s/^activate = 1\npkcs11/XX/m;
$off =~ s/(pkcs11-module-quirks[^\n]*\n)activate = 1\n/$1/;
$t->write_file('off.conf', $off);

my $engine_conf = <<EOF;
openssl_conf = openssl_def

[openssl_def]
engines = engine_section

[engine_section]
pkcs11 = pkcs11_section

[pkcs11_section]
engine_id = pkcs11
MODULE_PATH = $libsofthsm2_path
init = 1
PIN = 1234
EOF

$t->write_file('engine.conf', $engine_conf);
(my $badpin = $engine_conf) =~ s/PIN = 1234/PIN = 9999/;
$t->write_file('badpin.conf', $badpin);

my $d = $t->testdir();

$t->write_file('softhsm2.conf', <<EOF);
directories.tokendir = $d/tokens/
objectstore.backend = file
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

$t->write_file('bad.txt', '9999');

my @static = (
	'engine.conf', 'engine:nosuch:id', '',
	'engine.conf', 'engine:pkcs11:pkcs11:token=NginxZero;object=nosuch', '',
	'engine.conf', 'engine:pkcs11:slot_x', '',
	'badpin.conf', 'engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_0', '',
	'engine.conf', 'engine:pkcs11:pkcs11:token=NoSuch;object=nx_key_0', '',
	'openssl.conf', 'store:pkcs11:token=NginxZero;object=nx_key_0;pin-value=9999', '',
	'openssl.conf', 'store:pkcs11:token=NginxZero;object=nx_key_0', 'bad.txt',
	'openssl.conf', 'store:pkcs11:token=NoSuch;object=nx_key_0', 'pin.txt',
	'openssl.conf', 'store:pkcs11:token=NginxZero;object=nosuch', 'pin.txt',
	'openssl.conf', 'store:nosuch:x', '',
	'off.conf', 'store:pkcs11:token=NginxZero;object=nx_key_0', 'pin.txt',
);

my @lines;
for (my $i = 0; $i < @static; $i += 3) {
	push @lines, checked($t, @static[$i .. $i + 2]);
}

$t->run();

for my $l (@lines) {
	ok(1, "static: $l");
}

is(tls_line(8090), 'stream ok', 'variable key on a token');
for my $port (8091 .. 8095) {
	is(tls_line($port), undef, "variable key fails on $port");
}

$t->stop();


my @runtime = grep { /cannot load certificate key/ } split /\n/, $t->read_file('error.log');
s/^\S+ \S+ (\[\w+\]) \d+#\d+: \*\d+ /$1 / for @runtime;
ok(1, "runtime: $_") for @runtime;

###############################################################################

sub checked {
	my ($t, $conf, $key, $pass) = @_;
	my $d = $t->testdir();

	$pass = $pass ? "ssl_password_file $pass;" : '';
	$t->write_file_expand('test.conf', <<EOF);
%%TEST_GLOBALS%%
env SOFTHSM2_CONF;
events { }
stream {
    server {
        listen 127.0.0.1:8099 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key "$key";
        $pass
        return "x";
    }
}
EOF

	local $ENV{OPENSSL_CONF} = "$d/$conf";

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 1000) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	my $err = $t->read_file('test.err');
	return $err =~ /(\[\w+\]) (?:\d+#\d+: )?(cannot load certificate key.*?)(?: in \S+:\d+)?$/m
		? "$1 $2" : "$conf $key: $err";
}

done_testing();

###############################################################################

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
