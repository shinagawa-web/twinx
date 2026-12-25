#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use IO::Socket::SSL;
use Socket qw/ SOL_SOCKET SO_RCVBUF inet_aton pack_sockaddr_in /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()
	->has(qw/stream stream_ssl stream_return stream_set/)
	->has_daemon('openssl')->plan(8);

my ($two, $three, $four, $text) = map { $_ x 16 } qw/ $a $b $c $d /;
my $set = "set \$a 0123456789abcdef; set \$b $two;"
	. " set \$c $three; set \$d $four;";

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  sent  "\$server_port \$status \$bytes_sent";
    access_log  %%TESTDIR%%/sent.log  sent;

    ssl_certificate      cert.pem;
    ssl_certificate_key  cert.key;

    server {
        listen  127.0.0.1:8080 sndbuf=32k;
        $set
        return  $text;
    }

    server {
        listen  127.0.0.1:8443 ssl sndbuf=32k;
        $set
        return  $text;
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

my $dir = $t->testdir();

system('openssl req -x509 -new '
	. "-config $dir/openssl.conf -subj /CN=localhost/ "
	. "-out $dir/cert.pem -keyout $dir/cert.key "
	. ">>$dir/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->run();

my $size = 16 ** 5;
my ($plain, $tls) = (port(8080), port(8443));
my $line = qr/\[info\] .* connection timed out \(\d+: Connection timed out\) while returning text, client: 127\.0\.0\.1, server: 127\.0\.0\.1/;

my @slow = (client($plain), client($tls, 1));
my @silent = (client($plain), client($tls, 1));
my @got = (0, 0);

for my $second (1 .. 7) {
	for my $n (0, 1) {
		$got[$n] += take($slow[$n], $size / 8);
	}
	select undef, undef, undef, 1;
	unlike($t->read_file('error.log'), $line, 'no timeout yet')
		if $second == 3;
}

$got[$_] += take($slow[$_], $size) for 0, 1;

is($got[0], $size, 'whole text to a slow client');
is($got[1], $size, 'whole text to a slow client, ssl');

close $_ for @silent;

$t->stop();

my $errors = $t->read_file('error.log');
my $log = $t->read_file('sent.log');

like($errors, qr/$line:$plain$/m, 'timeout');
like($errors, qr/$line:$tls$/m, 'timeout, ssl');
like($log, qr/^$plain 200 [1-9]\d{0,5}$/m, 'timeout status');
like($log, qr/^$tls 200 0$/m, 'timeout status, ssl');
is(scalar(() = $log =~ /^\d+ 200 $size$/mg), 2, 'status of a whole text');

sub client {
	my ($port, $ssl) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp')
		or die "Can't create socket: $!\n";
	setsockopt($s, SOL_SOCKET, SO_RCVBUF, 32768) or die "setsockopt: $!\n";
	connect($s, pack_sockaddr_in($port, inet_aton('127.0.0.1')))
		or die "Can't connect: $!\n";
	return $s unless $ssl;
	return IO::Socket::SSL->start_SSL($s, SSL_verify_mode => 0)
		|| die "Can't start ssl: $SSL_ERROR\n";
}

sub take {
	my ($s, $want) = @_;
	my $got = 0;
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(8);
		while ($got < $want) {
			my $n = sysread($s, my $data, $want - $got) or last;
			$got += $n;
		}
		alarm(0);
	};
	alarm(0);
	return $got;
}
