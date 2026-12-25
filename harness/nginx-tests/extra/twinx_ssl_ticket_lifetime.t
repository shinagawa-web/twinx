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
	->has(qw/http http_ssl rewrite stream stream_ssl stream_return/)
	->has(qw/mail mail_ssl imap/)->has_daemon('openssl')->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen       127.0.0.1:8441 ssl;
        server_name  localhost;

        ssl_session_timeout 30d;
        return 200 OK;
    }

    server {
        listen       127.0.0.1:8442 ssl;
        server_name  localhost;

        ssl_session_timeout 1h;
        return 200 OK;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen  127.0.0.1:8443 ssl;

        ssl_session_timeout 30d;
        return  OK;
    }
}

mail {
    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    auth_http  http://127.0.0.1:8080/auth;

    server {
        listen    127.0.0.1:8444 ssl;
        protocol  imap;

        ssl_session_timeout 30d;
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
	or die "Can't create certificate: $!\n";

$t->run();

my $http = 'GET / HTTP/1.0\r\n\r\n';
my $imap = 'a1 LOGOUT\r\n';

is(lifetime(8441, 'tls1_3', $http), 604800, 'http 30d, TLSv1.3');
is(lifetime(8442, 'tls1_3', $http), 3600, 'http 1h, TLSv1.3');
is(lifetime(8443, 'tls1_3', ''), 604800, 'stream 30d, TLSv1.3');
is(lifetime(8444, 'tls1_3', $imap), 604800, 'mail 30d, TLSv1.3');

is(lifetime(8441, 'tls1_2', $http), 2592000, 'http 30d, TLSv1.2');
is(lifetime(8442, 'tls1_2', $http), 3600, 'http 1h, TLSv1.2');
is(lifetime(8443, 'tls1_2', ''), 2592000, 'stream 30d, TLSv1.2');
is(lifetime(8444, 'tls1_2', $imap), 2592000, 'mail 30d, TLSv1.2');

sub lifetime {
	my ($port, $version, $request) = @_;

	my $address = '127.0.0.1:' . port($port);
	my $out = `printf '$request' | timeout 8 openssl s_client -connect $address -servername localhost -ign_eof -msg -$version 2>&1`;

	Test::Nginx::log_core('||', $out);
	return 'no ticket' unless $out
		=~ /NewSessionTicket\s*\n\s+04(?: \S\S){3}((?: \S\S){4})/;
	return hex($1 =~ s/ //gr);
}
