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
	->has(qw/http http_ssl rewrite sni socket_ssl_sni/)
	->has_daemon('openssl')->plan(20);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    client_header_buffer_size 512;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  large;
        large_client_header_buffers 4 8k;
        return       200 $server_name;
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  small;
        large_client_header_buffers 4 1k;
        return       200 $server_name;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  small;
        large_client_header_buffers 4 1k;
        return       200 $server_name;
    }

    server {
        listen       127.0.0.1:8444 ssl;
        server_name  large;
        large_client_header_buffers 4 8k;
        return       200 $server_name;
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

for (['large', 8443], ['small', 8444]) {
	my ($default, $port) = @$_;
	my $by = "default $default";

	is(line($port, 'small', 'small'), 414, "$by, line, sni small");
	is(line($port, 'large', 'large'), 200, "$by, line, sni large");
	is(line($port, undef, $default), $default eq 'large' ? 200 : 414,
		"$by, line, no sni");

	is(before($port, 'small', 'small'), 400, "$by, before host, sni small");
	is(before($port, 'large', 'large'), 200, "$by, before host, sni large");
	is(before($port, 'large', 'small'), 200,
		"$by, before host, sni large, host small");
	is(before($port, undef, $default), $default eq 'large' ? 200 : 400,
		"$by, before host, no sni");

	is(after($port, 'large', 'small'), 400,
		"$by, after host, sni large, host small");
	is(after($port, 'small', 'large'), 200,
		"$by, after host, sni small, host large");
	is(after($port, undef, 'small'), 400, "$by, after host, no sni");
}

sub line {
	my ($port, $sni, $host) = @_;
	return status($port, $sni, '/' . 'u' x 2000, "Host: $host");
}

sub before {
	my ($port, $sni, $host) = @_;
	return status($port, $sni, '/', 'X-Long: ' . 'h' x 2000, "Host: $host");
}

sub after {
	my ($port, $sni, $host) = @_;
	return status($port, $sni, '/', "Host: $host", 'X-Long: ' . 'h' x 2000);
}

sub status {
	my ($port, $sni, $uri, @headers) = @_;
	my $r = http(
		join("\r\n", "GET $uri HTTP/1.1", @headers, 'Connection: close')
			. "\r\n\r\n",
		PeerAddr => '127.0.0.1:' . port($port),
		SSL => 1,
		SSL_hostname => $sni // '',
	);
	return ($r // '') =~ m!^HTTP/1\.1 (\d+) ! ? $1 : 'none';
}
