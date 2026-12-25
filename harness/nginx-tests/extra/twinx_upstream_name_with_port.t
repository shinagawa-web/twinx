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

my $t = Test::Nginx->new()->has(qw/http proxy rewrite stream stream_map/);

$t->write_file_expand('nginx.conf', <<'EOF')->plan(13);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream localhost:8081 {
        server 127.0.0.1:8082;
    }

    upstream plain {
        server 127.0.0.1:8082;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /fixed {
            proxy_pass http://localhost:8081;
        }

        location /port {
            set $h localhost;
            proxy_pass http://$h:8081;
        }

        location /all {
            set $h LOCALHOST:8081;
            proxy_pass http://$h;
        }

        location /plain {
            proxy_pass http://plain;
        }

        location /named {
            set $h plain;
            proxy_pass http://$h;
        }
    }

    server {
        listen       127.0.0.1:8081;
        return       200 "the address";
    }

    server {
        listen       127.0.0.1:8082;
        return       200 "the block";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    map $server_port $address {
        default  127.0.0.1:8081;
    }

    map $server_port $plain {
        default  plain;
    }

    upstream localhost:8081 {
        server 127.0.0.1:8082;
    }

    upstream 127.0.0.1:8081 {
        server 127.0.0.1:8082;
    }

    upstream plain {
        server 127.0.0.1:8082;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  localhost:8081;
    }

    server {
        listen      127.0.0.1:8084;
        proxy_pass  $address;
    }

    server {
        listen      127.0.0.1:8085;
        proxy_pass  plain;
    }

    server {
        listen      127.0.0.1:8086;
        proxy_pass  $plain;
    }
}

EOF

$t->run();

like(http_get('/fixed'), qr/the address$/, 'http, host and port');
like(http_get('/port'), qr/the address$/, 'http, host in a variable');
like(http_get('/all'), qr/the address$/, 'http, host and port in a variable');
like(http_get('/plain'), qr/the block$/, 'http, plain name');
like(http_get('/named'), qr/the block$/, 'http, plain name in a variable');

like(through(8083), qr/the address$/, 'stream, host and port');
like(through(8084), qr/the address$/, 'stream, address in a variable');
like(through(8085), qr/the block$/, 'stream, plain name');
like(through(8086), qr/the block$/, 'stream, plain name in a variable');

my $listen = 'listen 127.0.0.1:8087;';
my $server = 'server 127.0.0.1:8082;';

like(refused($t, "http { upstream none.invalid:8081 { $server }"
	. " server { $listen location / {"
	. " proxy_pass http://none.invalid:8081; } } }"),
	qr/host not found in upstream "none.invalid"/, 'http, no address');
like(refused($t, "stream { upstream none.invalid:8081 { $server }"
	. " server { $listen proxy_pass none.invalid:8081; } }"),
	qr/host not found in upstream "none.invalid/, 'stream, no address');
like(refused($t, "http { upstream name { $server } upstream name:80 { $server }"
	. " server { $listen location / { proxy_pass http://name:80; } } }"),
	qr/upstream "name" may not have port 80/, 'http, plain block and port');
like(refused($t, "stream { upstream name { $server } upstream name:80 { $server }"
	. " server { $listen proxy_pass name:80; } }"),
	qr/upstream "name" may not have port 80/, 'stream, plain block and port');

sub through {
	my ($port) = @_;
	return stream('127.0.0.1:' . port($port))
		->io("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
}

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();
	$t->write_file_expand('test.conf', "events { }\n$conf\n");
	return `$Test::Nginx::NGINX -t -p $d/ -c test.conf -e test.log 2>&1`;
}
