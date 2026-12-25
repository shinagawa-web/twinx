#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Digest::MD5 qw/ md5_hex /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl http_v2 proxy grpc uwsgi rewrite cache/)
	->has_daemon('openssl')->plan(17);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=c:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Host $proxy_host;
        add_header X-Port $proxy_port;

        location /http/ {
            proxy_pass HTTP://127.0.0.1:8081/;
        }
        location /https/ {
            proxy_pass HttpS://127.0.0.1:8082/;
        }
        location /port80/ {
            proxy_pass HTTP://127.0.0.2/;
            proxy_connect_timeout 1s;
        }
        location /port443/ {
            proxy_pass HTTPS://127.0.0.2/;
            proxy_connect_timeout 1s;
        }
        location /default/ {
            proxy_pass HTTP://127.0.0.1:8081/;
            proxy_redirect default;
        }
        location /cache/ {
            proxy_pass HTTP://127.0.0.1:8081/;
            proxy_cache c;
            proxy_cache_valid 1m;
        }
        location /grpc {
            grpc_pass GRPC://127.0.0.1:8083;
        }
        location /grpcs {
            grpc_pass GrpcS://127.0.0.1:8084;
        }
        location /refused/proxy {
            proxy_pass HTTP://127.0.0.1:8085;
        }
        location /refused/grpc {
            grpc_pass GRPC://127.0.0.1:8085;
        }
        location /refused/grpcs {
            grpc_pass GRPCS://127.0.0.1:8085;
        }
        location /refused/uwsgi {
            uwsgi_pass UWSGI://127.0.0.1:8085;
        }
        location /refused/suwsgi {
            uwsgi_pass SUWSGI://127.0.0.1:8085;
        }
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8082 ssl;
        listen       127.0.0.1:8083 http2;
        listen       127.0.0.1:8084 ssl http2;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;

        location / {
            add_header X-Seen "$scheme $request_uri";
            return 200 ok;
        }
        location /lower {
            return 302 http://127.0.0.1:8081/x;
        }
        location /upper302 {
            return 302 HTTP://127.0.0.1:8081/x;
        }
    }
}

END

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

$t->run();

is(field('/http/a', 'X-Seen'), 'http /a', 'HTTP');
is(field('/http/a', 'X-Host'), '127.0.0.1:' . port(8081), 'proxy_host');
is(field('/https/a', 'X-Seen'), 'https /a', 'HttpS');
is(field('/grpc', 'X-Seen'), 'http /grpc', 'GRPC');
is(field('/grpcs', 'X-Seen'), 'https /grpcs', 'GrpcS');

is(field('/http/lower', 'Location'), 'http://127.0.0.1:' . port(8081) . '/x',
	'redirect in lower case is kept');
like(field('/http/upper302', 'Location'), qr!^http://[^/]+/http/x$!,
	'redirect in upper case is changed');
is(field('/default/lower', 'Location'),
	'http://127.0.0.1:' . port(8081) . '/x',
	'proxy_redirect default, lower case');
like(field('/default/upper302', 'Location'), qr!^http://[^/]+/default/x$!,
	'proxy_redirect default, upper case');

http_get('/cache/k');
ok(-e "$d/cache/" . md5_hex('HTTP://127.0.0.1:' . port(8081) . '/k'),
	'default cache key');

http_get($_) for qw!/port80/a /port443/a /refused/proxy /refused/grpc
	/refused/grpcs /refused/uwsgi /refused/suwsgi!;

my $log = $t->read_file('error.log');
my $p = port(8085);

like($log, qr!upstream: "HTTP://127\.0\.0\.2:80/a"!, 'port 80');
like($log, qr!upstream: "HTTPS://127\.0\.0\.2:443/a"!, 'port 443');
like($log, qr!upstream: "HTTP://127\.0\.0\.1:$p/refused/proxy"!, 'HTTP log');
like($log, qr!upstream: "grpc://127\.0\.0\.1:$p"!, 'GRPC log');
like($log, qr!upstream: "grpcs://127\.0\.0\.1:$p"!, 'GRPCS log');
like($log, qr!upstream: "uwsgi://127\.0\.0\.1:$p"!, 'UWSGI log');
like($log, qr!upstream: "suwsgi://127\.0\.0\.1:$p"!, 'SUWSGI log');

sub field {
	my ($uri, $name) = @_;
	my $r = http_get($uri) || '';
	return $r =~ /^\Q$name\E: (.*?)\x0d$/mi ? $1 : "no $name: $r";
}
