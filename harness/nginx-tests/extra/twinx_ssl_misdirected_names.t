#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl sni rewrite socket_ssl_sni/)
	->has_daemon('openssl')->plan(14);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;
    ssl_client_certificate client.crt;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  a;
        ssl_verify_client optional;

        return 200 "single";
    }

    server {
        listen       127.0.0.1:8444 ssl default_server;
        server_name  a;

        return 200 "server a";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  b;
        ssl_verify_client optional;

        return 200 "server b";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  d;
        ssl_verify_client on;

        return 200 "server d";
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  a;
        ssl_verify_client on;

        return 200 "single on";
    }

    server {
        listen       127.0.0.1:8446 ssl;
        server_name  ~^(a)$;
        ssl_verify_client optional;

        return 200 "captures";
    }

    server {
        listen       127.0.0.1:8447 ssl;
        server_name  ~^a$;
        ssl_verify_client optional;

        return 200 "no captures";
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

foreach my $name ('localhost', 'client') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run();

like(get(8443, 'a', 'b'), qr/^HTTP\S+ 200 .*single$/s, 'one server');
like(get(8443, 'a', 'b', 1), qr/^HTTP\S+ 200 .*single$/s,
	'one server, certificate');
like(get(8443, 'c', 'b'), qr/^HTTP\S+ 200 .*single$/s,
	'one server, unknown name');
like(get(8445, 'a', 'b', 1), qr/^HTTP\S+ 200 .*single on$/s,
	'one server, verify on, certificate');
like(get(8445, 'a', 'b'), qr/^HTTP\S+ 400 .*No required SSL cert/s,
	'one server, verify on, no certificate');
like(get(8446, 'a', 'b'), qr/^HTTP\S+ 421 /, 'one server, captures');
like(get(8446, 'c', 'b'), qr/^HTTP\S+ 200 .*captures$/s,
	'one server, captures, unknown name');
like(get(8447, 'a', 'b'), qr/^HTTP\S+ 200 .*no captures$/s,
	'one server, regex without captures');

like(get(8444, 'c', 'b'), qr/^HTTP\S+ 200 .*server b$/s, 'unknown name');
like(get(8444, 'c', 'd'), qr/^HTTP\S+ 400 .*No required SSL cert/s,
	'unknown name, verify on');
like(get(8444, 'a', 'b'), qr/^HTTP\S+ 421 /, 'default name, another host');
like(get(8444, 'b', 'd'), qr/^HTTP\S+ 421 /, 'second name, another host');
like(get(8444, 'b', 'b'), qr/^HTTP\S+ 200 .*server b$/s, 'same name');
like(get(8444, 'b', 'a'), qr/^HTTP\S+ 200 .*server a$/s,
	'host of a server that does not verify');

sub get {
	my ($port, $sni, $host, $cert) = @_;
	return http(
		"GET / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n",
		PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_hostname => $sni,
		$cert ? (SSL_cert_file => "$d/client.crt",
			SSL_key_file => "$d/client.key") : ()
	) // '';
}
