#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    log_format status '$uri $status';

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        client_body_timeout 1s;

        access_log %%TESTDIR%%/status.log status;

        location /buffered {
            proxy_pass http://127.0.0.1:8081;
        }

        location /unbuffered {
            proxy_pass http://127.0.0.1:8081;
            proxy_request_buffering off;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        access_log off;

        location / {
            proxy_pass http://127.0.0.1:8082;
        }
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
	or die "Can't create certificate for localhost: $!\n";

$t->plan(2)->run();

for my $path ('/buffered', '/unbuffered') {
	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ body_more => 1, headers => [
		{ name => ':method', value => 'POST' },
		{ name => ':scheme', value => 'https' },
		{ name => ':path', value => $path },
		{ name => ':authority', value => 'localhost' },
		{ name => 'content-length', value => '10' }]});
	$s->h3_body('x', $sid, { body_more => 1 });
	select undef, undef, undef, 2.5;
}

$t->stop();

my $log = $t->read_file('status.log');

like($log, qr!^/buffered 408$!m, 'buffered body timeout logged as 408');
like($log, qr!^/unbuffered 408$!m, 'unbuffered body timeout logged as 408');
