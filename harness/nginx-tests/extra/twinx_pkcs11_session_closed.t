#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Socket::UNIX;

eval { require IO::Socket::SSL; };
plan(skip_all => 'IO::Socket::SSL not installed') if $@;

my $t = Test::Nginx->new()
	->has(qw/stream stream_ssl stream_return/)
	->has_daemon('openssl')->has_daemon('softhsm2-util')
	->has_daemon('p11-kit');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

env P11_KIT_SERVER_ADDRESS;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen       127.0.0.1:8081 ssl;
        ssl_certificate nx_key_0.crt;
        ssl_certificate_key "engine:pkcs11:pkcs11:token=NginxZero;object=nx_key_0";
        return "$pid";
    }
}

EOF

my ($module) = grep { -e } map { "$_/libsofthsm2.so" } (
	'/usr/lib/softhsm',
	'/usr/local/lib/softhsm',
	'/opt/local/lib/softhsm',
	'/lib64',
	split /:/, $ENV{TEST_NGINX_SOFTHSM} || ''
);

plan(skip_all => "libsofthsm2.so not found") unless $module;

my ($client) = glob('/usr/lib/*/pkcs11/p11-kit-client.so');

plan(skip_all => "p11-kit-client.so not found") unless $client;

$t->write_file('openssl.conf', <<EOF);
openssl_conf = openssl_def

[openssl_def]
engines = engine_sect

[engine_sect]
pkcs11 = pkcs11_engine

[pkcs11_engine]
engine_id = pkcs11
MODULE_PATH = $client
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
EOF

mkdir($d . '/tokens');

$ENV{SOFTHSM2_CONF} = "$d/softhsm2.conf";
$ENV{P11_KIT_SERVER_ADDRESS} = "unix:path=$d/token.sock";
$ENV{OPENSSL_CONF} = "$d/openssl.conf";

system('softhsm2-util --init-token --slot 0 --label NginxZero '
	. '--pin 1234 --so-pin 1234 '
	. ">>$d/openssl.out 2>&1");

system("openssl genrsa -out $d/nx_key_0.key 2048 "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create private key: $!\n";

system("softhsm2-util --import $d/nx_key_0.key --id 00 --label nx_key_0 "
	. '--token NginxZero --pin 1234 '
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't import private key: $!\n";

$t->run_daemon(\&token_daemon, $d, $module);

for (1 .. 50) {
	last if -S "$d/token.sock";
	select undef, undef, undef, 0.1;
}

system('openssl req -x509 -new '
	. "-subj /CN=nx_key_0/ -out $d/nx_key_0.crt -engine pkcs11 "
	. "-keyform engine -key 'pkcs11:token=NginxZero;object=nx_key_0' "
	. ">>$d/openssl.out 2>&1") == 0
	or plan(skip_all => "missing engine");

$t->run()->plan(4);

###############################################################################

my $pid = tls_line(8081);

like($pid, qr/^\d+$/, 'handshake');

$t->write_file('close', '');

is(tls_line(8081), $pid, 'handshake after the token closed the session');
ok(-e "$d/closed", 'session closed');
is(tls_line(8081), $pid, 'next handshake');

###############################################################################

sub token_daemon {
	my ($d, $module) = @_;

	my $server = IO::Socket::UNIX->new(
		Local => "$d/token.sock",
		Listen => 5
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		next if fork();
		token_client($d, $module, $client);
		exit 0;
	}
}

sub token_client {
	my ($d, $module, $client) = @_;

	socketpair(my $token, my $child, AF_UNIX, SOCK_STREAM, 0) or die;

	if (!fork()) {
		open STDIN, '<&', $child;
		open STDOUT, '>&', $child;
		close $token;
		exec 'p11-kit', 'remote', $module;
	}
	close $child;

	syswrite $token, read_bytes($client, 1);
	syswrite $client, read_bytes($token, 1);

	my ($open, $signed);

	while (1) {
		my $request = read_message($client);
		my $call = call_id($request);

		if ($signed && -e "$d/close" && !-e "$d/closed") {
			syswrite $token, $open;
			my $kept = unpack('Q>', substr(read_message($token), -8));

			foreach my $session (1 .. $kept - 1) {
				my $body = pack('NN/aQ>', 11, 'u', $session);
				syswrite $token, pack('NNN', 1, 0, length $body) . $body;
				read_message($token);
			}

			open my $fh, '>', "$d/closed";
		}

		$open = $request if $call == 10;
		$signed = 1 if $call == 42;

		syswrite $token, $request;
		syswrite $client, read_message($token);
	}
}

sub call_id {
	my ($message) = @_;
	my $options = unpack('x4N', $message);
	return unpack('N', substr($message, 12 + $options, 4));
}

sub read_message {
	my ($s) = @_;
	my $head = read_bytes($s, 12);
	my (undef, $options, $body) = unpack('NNN', $head);
	return $head . read_bytes($s, $options + $body);
}

sub read_bytes {
	my ($s, $n) = @_;
	my $data = '';

	while (length $data < $n) {
		sysread($s, $data, $n - length $data, length $data) or exit 0;
	}

	return $data;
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
