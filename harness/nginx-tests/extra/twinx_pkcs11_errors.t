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
	->has(qw/stream stream_ssl stream_return stream_map http http_ssl rewrite map openssl:3/)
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
        %%PORT_8094%%  "store:pkcs11:token=NoSuch;object=nx_key_0;pin-value=1234";
        %%PORT_8095%%  "store:pkcs11:token=NginxZero;object=nosuch;pin-value=1234";
        default        "store:pkcs11:token=NginxZero;object=nx_key_0";
    }

    server {
        listen       127.0.0.1:8090 ssl;
        listen       127.0.0.1:8091 ssl;
        listen       127.0.0.1:8092 ssl;
        listen       127.0.0.1:8094 ssl;
        listen       127.0.0.1:8095 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key $k;
        ssl_password_file pin.txt;
        return "stream ok";
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $server_port $hk {
        %%PORT_8081%%  "engine:nosuch:id";
        %%PORT_8082%%  "store:nosuch:x";
        %%PORT_8084%%  "store:pkcs11:token=NoSuch;object=nx_key_0;pin-value=1234";
        %%PORT_8085%%  "store:pkcs11:token=NginxZero;object=nosuch;pin-value=1234";
        default        "store:pkcs11:token=NginxZero;object=nx_key_0";
    }

    server {
        listen       127.0.0.1:8080 ssl;
        listen       127.0.0.1:8081 ssl;
        listen       127.0.0.1:8082 ssl;
        listen       127.0.0.1:8084 ssl;
        listen       127.0.0.1:8085 ssl;
        server_name  localhost;
        ssl_certificate localhost.crt;
        ssl_certificate_key $hk;
        ssl_password_file pin.txt;

        location / {
            return 200 "http ok";
        }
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

my $by_id = qr!\QENGINE_by_id() failed (SSL: error:12800067:DSO support routines::could not load the shared library:filename(\E(/usr/lib/[\w-]+/engines-3)\Q/nosuch.so): \E\1\Q/nosuch.so: cannot open shared object file: No such file or directory error:12800067:DSO support routines::could not load the shared library error:13000084:engine routines::dso not found error:13000074:engine routines::no such engine:id=nosuch)\E!;
my $no_loader = 'error:1608010C:STORE routines::unsupported:No store loader found. For standard store loaders you need at least one of the default or base providers available. Did you forget to load them? Info: Global default library context';
my $load = sub { "ENGINE_load_private_key() failed (SSL: $_[0] error:13000080:engine routines::failed loading private key)" };
my $not_found = $load->('error:40000065:pkcs11 engine::object not found');

my @static = (
	'engine.conf', 'engine:nosuch:id', '', $by_id,
	'engine.conf', 'engine:pkcs11:pkcs11:token=NginxZero;object=nosuch', '', $not_found,
	'engine.conf', 'engine:pkcs11:slot_x', '', $load->('error:40000064:pkcs11 engine::invalid id'),
	'badpin.conf', 'engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_0', '', $load->('error:418000A0:PKCS#11 module::PIN incorrect'),
	'engine.conf', 'engine:pkcs11:pkcs11:token=NoSuch;object=nx_key_0', '', $not_found,
	'openssl.conf', 'store:pkcs11:token=NginxZero;object=nx_key_0;pin-value=9999', '', 'OSSL_STORE_load() failed',
	'openssl.conf', 'store:pkcs11:token=NginxZero;object=nx_key_0', 'bad.txt', 'OSSL_STORE_load() failed',
	'openssl.conf', 'store:pkcs11:token=NoSuch;object=nx_key_0', 'pin.txt', 'OSSL_STORE_load() failed',
	'openssl.conf', 'store:pkcs11:token=NginxZero;object=nosuch', 'pin.txt', 'OSSL_STORE_load() failed',
	'openssl.conf', 'store:nosuch:x', '', 'OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(nosuch:x) ' . $no_loader . ', Scheme (nosuch : 0), Properties (<null>))',
	'off.conf', 'store:pkcs11:token=NginxZero;object=nx_key_0', 'pin.txt', 'OSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(pkcs11:token=NginxZero;object=nx_key_0) ' . $no_loader . ', Scheme (pkcs11 : 0), Properties (<null>))',
);

my @lines;
for (my $i = 0; $i < @static; $i += 4) {
	my ($conf, $key, $pass, $text) = @static[$i .. $i + 3];
	push @lines, [checked($t, $conf, $key, $pass), $key, $text];
}

$t->run()->plan(@lines + 18);

###############################################################################

for (@lines) {
	my ($line, $key, $text) = @$_;
	my $head = qq![emerg] cannot load certificate key "$key": !;
	if (ref $text) {
		like($line, qr/^\Q$head\E$text$/, "refused: $key");
	} else {
		is($line, $head . $text, "refused: $key");
	}
}

is(tls_line(8090), 'stream ok', 'variable key on a token');
for my $port (8091, 8092, 8094, 8095) {
	is(tls_line($port), undef, "variable key fails on $port");
}

is(http_line(8080), "HTTP/1.1 200 OK\r\n", 'http variable key on a token');
for my $port (8081, 8082, 8084, 8085) {
	is(http_line($port), undef, "http variable key fails on $port");
}

$t->stop();

my $log = $t->read_file('error.log');
my %runtime = (
	8091 => ['engine:nosuch:id', $by_id],
	8092 => ['store:nosuch:x', qr!\QOSSL_STORE_open() failed (SSL: error:80000002:system library::No such file or directory:calling stat(nosuch:x) $no_loader, Scheme (nosuch : 0), Properties (<null>))\E!],
	8094 => ['store:pkcs11:token=NoSuch;object=nx_key_0;pin-value=1234', qr/\QOSSL_STORE_load() failed\E/],
	8095 => ['store:pkcs11:token=NginxZero;object=nosuch;pin-value=1234', qr/\QOSSL_STORE_load() failed\E/],
);
for my $port (sort keys %runtime) {
	my ($key, $text) = @{$runtime{$port}};
	my $server = '127.0.0.1:' . port($port);
	like($log, qr/ \[error\] \d+#\d+: \*\d+ \Qcannot load certificate key "$key": \E$text\Q while SSL handshaking, client: 127.0.0.1, server: $server\E$/m,
		"variable key error logged: $key");
}
my %http = (
	8081 => 8091, 8082 => 8092, 8084 => 8094, 8085 => 8095,
);
for my $port (sort keys %http) {
	my ($key, $text) = @{$runtime{$http{$port}}};
	my $server = '127.0.0.1:' . port($port);
	my ($seen) = $log =~ /^(.*\Q"$key"\E.*\Q$server\E)$/m;
	like($log, qr/ \[error\] \d+#\d+: \*\d+ \Qcannot load certificate key "$key": \E$text\Q while SSL handshaking, client: 127.0.0.1, server: $server\E$/m,
		"http variable key error logged: " . ($seen // "none for $key"));
}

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

sub http_line {
	my ($port) = @_;
	my $line;

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		my $s = IO::Socket::SSL->new(
			PeerAddr => '127.0.0.1:' . port($port),
			SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		) or die "$IO::Socket::SSL::SSL_ERROR\n";
		$s->print("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
		$line = $s->getline();
		alarm(0);
	};
	alarm(0);

	return $line;
}

###############################################################################
