#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl sni socket_ssl_sni/)
	->has_daemon('openssl')->plan(21);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    error_log %%TESTDIR%%/info.log info;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  a;

        ssl_verify_client on;
        ssl_client_certificate a.client.crt;

        return 200 "server a";
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  b;

        ssl_verify_client on;
        ssl_client_certificate b.client.crt;

        return 200 "server b";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  a;

        return 200 "server a";
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  b;

        ssl_verify_client on;
        ssl_client_certificate b.client.crt;

        return 200 "server b";
    }

    server {
        listen       127.0.0.1:8445 ssl;
        server_name  a;

        ssl_verify_client on;
        ssl_client_certificate a.client.crt;

        return 200 "server a";
    }

    server {
        listen       127.0.0.1:8446 ssl;
        server_name  ~^(a)$;

        ssl_verify_client on;
        ssl_client_certificate a.client.crt;

        return 200 "server a";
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

foreach my $name ('localhost', 'a.client', 'b.client') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run();

my $v10 = 'GET /10 HTTP/1.0' . CRLF . CRLF;
my $v09 = 'GET /09' . CRLF;

like(get(8443, 'b', 'b', $v10), qr/^HTTP\S+ 421 /, 'HTTP/1.0, second name');
like(get(8443, 'b', 'b', $v09), qr/421 Misdirected/, 'HTTP/0.9, second name');
like(get(8443, 'a', 'a', $v10), qr/^HTTP\S+ 421 /, 'HTTP/1.0, default name');
like(get(8443, 'a', 'a', $v09), qr/421 Misdirected/, 'HTTP/0.9, default name');

like(get(8443, 'c', 'a', $v10), qr/server a$/, 'HTTP/1.0, unknown name');
like(get(8443, 'c', 'a', $v09), qr/server a$/, 'HTTP/0.9, unknown name');
like(get(8443, undef, 'a', $v10), qr/server a$/, 'HTTP/1.0, no name');
like(get(8443, undef, 'a', $v09), qr/server a$/, 'HTTP/0.9, no name');

like(get(8444, 'b', 'b', $v10), qr/server a$/, 'HTTP/1.0, default not verifying');
like(get(8444, 'b', 'b', $v09), qr/server a$/, 'HTTP/0.9, default not verifying');
like(get(8445, 'a', 'a', $v10), qr/server a$/, 'HTTP/1.0, single server');
like(get(8445, 'a', 'a', $v09), qr/server a$/, 'HTTP/0.9, single server');
like(get(8446, 'a', 'a', $v10), qr/^HTTP\S+ 421 /, 'single server, captures');

like(get(8443, 'a', 'a', host('a')), qr/server a$/, 'default name, its host');
like(get(8443, 'b', 'b', host('b')), qr/server b$/, 'second name, its host');
like(get(8443, 'b', 'b', host('a')), qr/^HTTP\S+ 421 /, 'second name, host a');
like(get(8443, 'a', 'a', host('b')), qr/^HTTP\S+ 421 /, 'default name, host b');

$t->stop();

my $log = $t->read_file('info.log');
my $msg = 'client attempted to request the server name '
	. 'different from the one that was negotiated '
	. 'while reading client request';

like($log, qr!\[info\] .*$msg headers, client: 127.0.0.1, server: b, request: "GET /10 HTTP/1.0"$!m,
	'HTTP/1.0 logged');
like($log, qr!\[info\] .*$msg line, client: 127.0.0.1, server: b, request: "GET /09"$!m,
	'HTTP/0.9 logged');
like($log, qr!\[info\] .*$msg headers, client: 127.0.0.1, server: a, request: "GET /10 HTTP/1.0"$!m,
	'default name logged');
like($log, qr!\[info\] .*$msg headers, client: 127.0.0.1, server: b, request: "GET / HTTP/1.0", host: "a"$!m,
	'host logged');

sub host {
	my ($host) = @_;
	return 'GET / HTTP/1.0' . CRLF . "Host: $host" . CRLF . CRLF;
}

sub get {
	my ($port, $sni, $cert, $request) = @_;
	return http(
		$request,
		PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_hostname => defined $sni ? $sni : '',
		SSL_cert_file => "$d/$cert.client.crt",
		SSL_key_file => "$d/$cert.client.key"
	) // '';
}
