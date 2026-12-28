#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy rewrite/)
	->has_daemon('openssl')->plan(9);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format early "$uri:$ssl_early_data:$connection_requests";

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_protocols TLSv1.3;
        ssl_early_data on;

        access_log %%TESTDIR%%/early.log early;

        location / {
            return 200 "uri:$uri early:$ssl_early_data:";
        }

        location /body {
            proxy_pass http://127.0.0.1:8081;
            proxy_set_header Early-Data $ssl_early_data;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "uri:$uri early:$http_early_data:";
        }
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

my $split = request('/split', 'keep-alive');

$t->write_file('full', request('/full', 'close'));
$t->write_file('early', request('/first', 'keep-alive')
	. request('/second', 'keep-alive') . substr($split, 0, 20));
$t->write_file('head', "POST /body HTTP/1.1\r\nHost: localhost\r\n"
	. "Connection: close\r\nContent-Length: 10\r\n\r\n01234");

$t->run();

my $client = 'openssl s_client -connect 127.0.0.1:' . port(8443)
	. ' -servername localhost -tls1_3 -ign_eof';

my $r = `$client -sess_out $d/session <$d/full 2>&1`;
like($r, qr!uri:/full early::!, 'full handshake');

$r = later($d, "$client -sess_in $d/session -early_data $d/early",
	substr($split, 20) . request('/last', 'close'));
like($r, qr/Early data was accepted/, 'early data accepted');
like($r, qr!uri:/first early:1:!, 'first request in early data');
like($r, qr!uri:/second early:1:!, 'second request in early data');
like($r, qr!uri:/split early::!, 'request ended after the handshake');
like($r, qr!uri:/last early::!, 'request after the handshake');

`$client -sess_out $d/session <$d/full 2>&1`;
$r = later($d, "$client -sess_in $d/session -early_data $d/head", '56789');
like($r, qr!uri:/body early::!, 'body ended after the handshake');

$t->stop();

$r = $t->read_file('early.log');
like($r, qr!^/first:1:1\n/second:1:2$!m, 'early data, log');
like($r, qr!^/split:-:3\n/last:-:4$!m, 'after the handshake, log');

sub later {
	my ($d, $command, $data) = @_;
	open my $pipe, '|-', "$command >$d/later.out 2>&1" or die "$!\n";
	select undef, undef, undef, 1;
	syswrite($pipe, $data);
	close $pipe;
	open my $out, '<', "$d/later.out" or die "$!\n";
	local $/;
	return <$out>;
}

sub request {
	my ($uri, $connection) = @_;
	return "GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: $connection\r\n\r\n";
}
