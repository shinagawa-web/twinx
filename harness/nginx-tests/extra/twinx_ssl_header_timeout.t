#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Time::HiRes qw/time sleep/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl socket_ssl/)
	->has_daemon('openssl')->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        client_header_timeout 1s;
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->run();

local $SIG{PIPE} = 'IGNORE';

my @hello = split //, pack('H*', '1603010200010001fc0303') . "\0" x 8;

my %clients = map { $_ => connected() } qw/silent three each late/;
my ($start, $sent, %closed) = (time(), 0);

$clients{three}->syswrite(join '', @hello[0 .. 2]);

while (%clients && time() - $start < 5) {
	my $now = time() - $start;

	if ($clients{each} && $now >= $sent * 0.4) {
		$clients{each}->syswrite($hello[$sent++]);
	}

	if ($clients{late} && $now >= 0.6
		&& !$clients{late}->isa('IO::Socket::SSL'))
	{
		$clients{late}->blocking(1);
		IO::Socket::SSL->start_SSL($clients{late},
			SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE())
			or die "Can't end the handshake: $!\n";
		$clients{late}->blocking(0);
	}

	for my $name (keys %clients) {
		my $n = $clients{$name}->sysread(my $buf, 4096);
		next if $n || !defined $n && $!{EAGAIN};
		$closed{$name} = time() - $start;
		delete $clients{$name};
	}

	sleep(0.02);
}

in_time('silent', 'nothing sent');
in_time('three', 'three bytes sent');
in_time('each', 'a byte sent each 0.4 s');
in_time('late', 'nothing sent after the handshake');

$t->stop();

my $log = $t->read_file('error.log');
my $line = qr/\[info\] .*client timed out \(110: Connection timed out\) while/;

is(() = $log =~ /$line SSL handshaking, client: 127/g, 3,
	'timed out in the handshake, log');
is(() = $log =~ /$line waiting for request, client: 127/g, 1,
	'timed out after the handshake, log');

sub connected {
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8443),
	) or die "Can't connect to nginx: $!\n";
	$s->blocking(0);
	return $s;
}

sub in_time {
	my ($name, $what) = @_;
	my $at = $closed{$name} // 'never';
	ok($at ne 'never' && $at > 0.8 && $at < 1.5, "$what, closed in time")
		or diag("closed: $at");
}
