#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl rewrite/)
	->has_daemon('openssl')->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format pipe "$uri:$pipe:$connection_requests";

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_protocols TLSv1.3;
        ssl_early_data on;

        access_log %%TESTDIR%%/pipe.log pipe;

        location / {
            return 200 "uri:$uri pipe:$pipe early:$ssl_early_data:";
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

$t->write_file('full', request('/full', 'close'));
$t->write_file('early', request('/first', 'keep-alive')
	. request('/second', 'close'));

$t->run();

my $client = 'openssl s_client -connect 127.0.0.1:' . port(8443)
	. ' -servername localhost -tls1_3 -ign_eof';

my $r = `$client -sess_out $d/session <$d/full 2>&1`;
like($r, qr!uri:/full pipe:\. early::!, 'full handshake');

$r = `$client -sess_in $d/session -early_data $d/early </dev/null 2>&1`;
like($r, qr/Early data was accepted/, 'early data accepted');
like($r, qr!uri:/first pipe:\. early:1:!, 'first request in early data');
like($r, qr!uri:/second pipe:p !, 'second request in early data');

$t->stop();

$r = $t->read_file('pipe.log');
like($r, qr!^/first:\.:1$!m, 'first request in early data, log');
like($r, qr!^/second:p:2$!m, 'second request in early data, log');

sub request {
	my ($uri, $connection) = @_;
	return "GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: $connection\r\n\r\n";
}
