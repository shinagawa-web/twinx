#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_return stream_pass stream_ssl/)
	->has(qw/stream_ssl_preread stream_realip socket_ssl_sni unix/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server { listen 127.0.0.1:8080; pass 127.0.0.1:8090; }
    server { listen 127.0.0.1:8081; pass 127.0.0.1:8091; }
    server { listen 127.0.0.1:8082; pass 0.0.0.0:%%PORT_8091%%; }
    server { listen 127.0.0.1:8083; pass unix:%%TESTDIR%%/s.sock; }
    server { listen 127.0.0.1:8084; pass 127.0.0.1:8084; }
    server { listen 127.0.0.1:8085; pass 0.0.0.0:%%PORT_8090%%; }
    server { listen 127.0.0.1:8086; ssl_preread on; pass 127.0.0.1:8092; }
    server { listen 127.0.0.1:8087 ssl; pass 127.0.0.1:8093; }
    server { listen 127.0.0.1:8088 ssl; pass 127.0.0.1:8092; }
    server {
        listen 127.0.0.1:8089 proxy_protocol;
        set_real_ip_from 127.0.0.1;
        pass 127.0.0.1:8094;
    }

    server { listen 127.0.0.1:8090; return "exact $server_addr:$server_port"; }
    server { listen %%PORT_8091%%; return "any $server_addr:$server_port"; }
    server { listen unix:%%TESTDIR%%/s.sock; return "unix"; }
    server { listen 127.0.0.1:8092 ssl; return "tls $ssl_server_name"; }
    server { listen 127.0.0.1:8093; return "plain $ssl_server_name"; }
    server {
        listen 127.0.0.1:8094;
        return "$remote_addr $proxy_protocol_addr";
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

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->run()->plan(11);

my ($exact, $any, $first) = map { port($_) } 8090, 8091, 8082;

is(get(8080), "exact 127.0.0.1:$exact", 'address');
is(get(8081), "any 127.0.0.1:$any", 'wildcard listener');
is(get(8082), "any 127.0.0.1:$first", 'wildcard listener and address');
is(get(8083), 'unix', 'unix');
is(get(8084), '', 'own port');
is(get(8085), '', 'wildcard address only');
is(get(8086, 'a.test'), 'tls a.test', 'preread');
is(get(8087, 'a.test'), 'plain a.test', 'after ssl');
is(get(8088, 'a.test'), 'tls a.test', 'ssl once');
is(stream('127.0.0.1:' . port(8089))->io("PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n"),
	'192.0.2.1 192.0.2.1', 'client address');

$t->stop();

like($t->read_file('error.log'), qr/stream pass cycle while passing/,
	'own port - error');

sub get {
	my ($port, $name) = @_;
	return stream(
		PeerAddr => '127.0.0.1:' . port($port),
		$name ? (SSL => 1, SSL_hostname => $name) : ()
	)->read();
}
