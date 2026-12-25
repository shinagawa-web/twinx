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
	->has(qw/http http_ssl map stream stream_ssl stream_return stream_map/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $ssl_server_name $name {
        default   localhost;
        other     other;
    }

    server {
        listen       127.0.0.1:8443 ssl;
        ssl_certificate $name.crt;
        ssl_certificate_key localhost.key;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key $name.key;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $ssl_server_name $name {
        default   localhost;
        other     other;
    }

    server {
        listen       127.0.0.1:8445 ssl;
        ssl_certificate $name.crt;
        ssl_certificate_key localhost.key;
        return       BODY;
    }

    server {
        listen       127.0.0.1:8446 ssl;
        ssl_certificate localhost.crt;
        ssl_certificate_key $name.key;
        return       BODY;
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

foreach my $name ('localhost', 'other') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run()->plan(8);

foreach my $case (
	['http, certificate', 8443, 'localhost'],
	['http, key', 8444, 'other'],
	['stream, certificate', 8445, 'localhost'],
	['stream, key', 8446, 'other'],
) {
	my ($what, $port, $key) = @$case;
	is(logged($t, $port, 'localhost'), '', "$what that fits");
	like(logged($t, $port, 'other'), line($t, $port, $key),
		"$what of another");
}

sub line {
	my ($t, $port, $key) = @_;
	my $file = quotemeta($t->testdir() . "/$key.key");
	$port = port($port);
	my $begin = qr/\S+ \S+/;
	my $end = qr/while SSL handshaking, client: 127\.0\.0\.1, server: 127\.0\.0\.1:$port/;
	return qr/^$begin \[error\] \d+#\d+: \*(\d+) SSL_use_PrivateKey\("$file"\) failed \(SSL: \S.*\) $end\n$begin \[info\] \d+#\d+: \*\1 SSL_do_handshake\(\) failed \(SSL: \S.*\) $end$/;
}

sub logged {
	my ($t, $port, $name) = @_;
	my $from = length $t->read_file('error.log');
	$port = port($port);
	my $out = qx{printf '' | timeout 5 openssl s_client -connect 127.0.0.1:$port -servername $name 2>&1};
	select undef, undef, undef, 0.3;
	return join "\n", grep { /SSL/ && !/\[debug\]/ }
		split /\n/, substr($t->read_file('error.log'), $from);
}
