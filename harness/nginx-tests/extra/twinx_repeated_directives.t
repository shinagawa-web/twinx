#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite grpc http_v2 gzip/)
	->has(qw/dav userid referer sub addition ssi charset fastcgi scgi uwsgi/)
	->has(qw/memcached stub_status empty_gif flv mp4 upstream_zone/)
	->has(qw/upstream_random stream stream_return mail/);

my $listen = 'listen 127.0.0.1:8080;';

my @taken = (
	'grpc_set_header' => ['A a', 'B b'],
	'gzip_proxied' => ['expired', 'no-cache'],
	'gzip_disable' => ['a', 'b'],
	'gzip_types' => ['text/css', 'text/xml'],
	'addition_types' => ['text/css', 'text/xml'],
	'charset_types' => ['text/css', 'text/plain'],
	'ssi_types' => ['text/css', 'text/xml'],
	'sub_filter_types' => ['text/css', 'text/xml'],
	'dav_methods' => ['PUT', 'DELETE'],
	'userid_flags' => ['secure', 'httponly'],
	'valid_referers' => ['none', 'a.example'],
	'fastcgi_split_path_info' => ['^(a)(b)$', '^(c)(d)$'],
	'stub_status' => ['', ''],
	'empty_gif' => ['', ''],
	'flv' => ['', ''],
	'mp4' => ['', ''],
	(map { ("${_}_next_upstream" => ['error', 'timeout']) }
		qw/proxy grpc memcached fastcgi scgi uwsgi/),
	(map { ("${_}_cache_methods" => ['POST', 'GET'],
		"${_}_cache_use_stale" => ['error', 'timeout']) }
		qw/proxy fastcgi scgi uwsgi/),
);

my @refused = (
	'http { server { gzip on; gzip off; } }' => '"gzip" directive is duplicate',
	'http { limit_rate 1k; limit_rate 1k; }' => '"limit_rate" directive is duplicate',
	'http { proxy_ssl_name a; proxy_ssl_name b; }'
		=> '"proxy_ssl_name" directive is duplicate',
	'stream { proxy_next_upstream on; proxy_next_upstream on; }'
		=> '"proxy_next_upstream" directive is duplicate',
	"stream { server { $listen return a; return b; } }"
		=> '"return" directive is duplicate',
	'mail { server_name a; server_name b; }'
		=> '"server_name" directive is duplicate',
	'stream { upstream u { server 127.0.0.1:8081; resolver 127.0.0.1; resolver 127.0.0.1; } }'
		=> '"resolver" directive is duplicate',
);

for my $port (qw/x 0 70000 +80/) {
	my $a = "127.0.0.1:$port";
	push @refused,
		"http { server { location / { proxy_pass http://$a/b; } } }"
			=> "invalid port in upstream \"$a/b\"",
		"http { upstream u { server $a; } }"
			=> "invalid port in upstream \"$a\"",
		"http { server { listen $a; } }"
			=> "invalid port in \"$a\" of the \"listen\" directive",
		"http { resolver $a; }" => "invalid port in resolver \"$a\"";
}

my $bad = '127.0.0.1:x';

push @refused,
	(map { ("http { server { location / { ${_}_pass $bad; } } }"
		=> "invalid port in upstream \"$bad\"") }
		qw/grpc fastcgi scgi uwsgi memcached/),
	"http { server { location / { grpc_pass grpc://$bad; } } }"
		=> "invalid port in upstream \"$bad\"",
	"http { server { location / { fastcgi_pass 127.0.0.1:8081/a; } } }"
		=> 'invalid host in upstream "127.0.0.1:8081/a"',
	'http { server { listen [::]:x; } }'
		=> 'invalid port in "[::]:x" of the "listen" directive',
	'http { server { listen 70000; } }'
		=> 'invalid port in "70000" of the "listen" directive',
	'http { upstream u { server ::1; } }' => 'invalid port in upstream "::1"',
	"http { access_log syslog:server=$bad; }"
		=> "invalid port in syslog server \"$bad\"",
	"stream { upstream u { server $bad; } }"
		=> "invalid port in upstream \"$bad\"",
	"stream { server { $listen proxy_pass $bad; } }"
		=> "invalid port in upstream \"$bad\"",
	"stream { server { listen $bad; return a; } }"
		=> "invalid port in \"$bad\" of the \"listen\" directive",
	"mail { server { listen $bad; } }"
		=> "invalid port in \"$bad\" of the \"listen\" directive",
	"mail { auth_http http://$bad/a; }"
		=> "invalid port in auth_http \"$bad/a\"";

$t->plan(@taken / 2 + @refused / 2 + 2 + 22);
$t->write_file('error.log', '');

while (my ($name, $args) = splice @taken, 0, 2) {
	my $lines = join ' ', map { "$name $_;" } @$args;
	like(checked($t, "http { %%TEST_GLOBALS_HTTP%% server { $listen location / { $lines } } }"),
		qr/test is successful/, "$name twice");
}

for my $lines ('random two; random;', 'zone a 1m; zone b 1m;') {
	like(checked($t, "http { %%TEST_GLOBALS_HTTP%% upstream u { $lines server 127.0.0.1:8081; } }"),
		qr/test is successful/, $lines);
}

while (my ($conf, $text) = splice @refused, 0, 2) {
	my $err = checked($t, $conf);
	my $said = $err =~ /\[emerg\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/m ? $1 : $err;
	is($said, expanded($t, $text), $conf);
}

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=c:1m;

    upstream u {
        server 127.0.0.1:8081 max_fails=0;
        server 127.0.0.1:8082 max_fails=0;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        types {
            text/css css;
            text/xml xml;
            text/plain txt;
        }

        location /grpc {
            grpc_set_header X-A a;
            grpc_set_header X-B b;
            grpc_pass 127.0.0.1:8083;
        }

        location /proxied/ {
            gzip on;
            gzip_min_length 0;
            gzip_types text/plain;
            gzip_proxied no-cache;
            gzip_proxied no-store;
            proxy_pass http://127.0.0.1:8081/;
        }

        location /gzip/ {
            alias %%TESTDIR%%/;
            gzip on;
            gzip_min_length 0;
            gzip_types text/css;
            gzip_types text/xml;
            gzip_disable first;
            gzip_disable second;
        }

        location /sub/ {
            alias %%TESTDIR%%/;
            sub_filter body changed;
            sub_filter_types text/css;
            sub_filter_types text/xml;
        }

        location /charset/ {
            alias %%TESTDIR%%/;
            charset utf-8;
            charset_types text/css;
            charset_types text/xml;
        }

        location /methods {
            proxy_pass http://127.0.0.1:8081/ok;
            proxy_cache c;
            proxy_cache_key $uri;
            proxy_cache_valid 1m;
            proxy_cache_methods POST;
            proxy_cache_methods GET;
            add_header X-Cache $upstream_cache_status;
        }

        location /stale/ {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache c;
            proxy_cache_valid 200 1s;
            proxy_cache_use_stale http_503;
            proxy_cache_use_stale http_404;
            add_header X-Cache $upstream_cache_status always;
        }

        location /next {
            proxy_pass http://u;
            proxy_next_upstream http_404;
            proxy_next_upstream http_503;
        }

        location /dav/ {
            alias %%TESTDIR%%/;
            dav_methods PUT;
            dav_methods DELETE;
        }

        location /userid {
            userid on;
            userid_flags secure;
            userid_flags httponly;
            return 204;
        }

        location /referer {
            valid_referers a.example;
            valid_referers b.example;
            return 200 "invalid:$invalid_referer;";
        }

        location /index/ {
            alias %%TESTDIR%%/;
            index page.css;
            index missing.html;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /no-cache { add_header Cache-Control no-cache; return 200 body; }
        location /no-store { add_header Cache-Control no-store; return 200 body; }
        location /private { add_header Cache-Control private; return 200 body; }
        location /ok { return 200 ok; }
        location /next { return 404; }

        location /stale/503 {
            if (-f %%TESTDIR%%/down) { return 503; }
            return 200 ok;
        }

        location /stale/404 {
            if (-f %%TESTDIR%%/down) { return 404; }
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location /next { return 200 second; }
    }

    server {
        listen       127.0.0.1:8083;
        server_name  localhost;
        http2 on;

        location / {
            add_header X-Got "$http_x_a$http_x_b";
            return 200 ok;
        }
    }
}

EOF

$t->write_file('page.css', 'body');
$t->write_file('page.xml', 'body');
$t->run();

like(http_get('/grpc'), qr/X-Got: ab\x0d/i, 'both grpc_set_header lines');

like(via('/proxied/no-cache'), qr/Content-Encoding: gzip/, 'first gzip_proxied');
like(via('/proxied/no-store'), qr/Content-Encoding: gzip/, 'second gzip_proxied');
unlike(via('/proxied/private'), qr/Content-Encoding/, 'neither gzip_proxied');

like(agent('/gzip/page.css', "none"), qr/Content-Encoding: gzip/, 'first gzip_types');
like(agent('/gzip/page.xml', "none"), qr/Content-Encoding: gzip/, 'second gzip_types');
unlike(agent('/gzip/page.css', 'first'), qr/Content-Encoding/, 'first gzip_disable');
unlike(agent('/gzip/page.css', 'second'), qr/Content-Encoding/, 'second gzip_disable');

like(http_get('/sub/page.css'), qr/changed/, 'first sub_filter_types');
like(http_get('/charset/page.css'), qr/charset=utf-8/, 'first charset_types');

post('/methods');
like(post('/methods'), qr/X-Cache: HIT/, 'first proxy_cache_methods');

http_get('/stale/503');
http_get('/stale/404');
$t->write_file('down', '');
select undef, undef, undef, 2.1;
like(http_get('/stale/503'), qr/X-Cache: STALE/, 'first proxy_cache_use_stale');
like(http_get('/stale/404'), qr/X-Cache: STALE/, 'second proxy_cache_use_stale');

like(http_get('/next'), qr/second/, 'first proxy_next_upstream');
like(http_get('/next'), qr/second/, 'first proxy_next_upstream again');

like(http("PUT /dav/new HTTP/1.0\x0d\x0aHost: localhost\x0d\x0aContent-Length: 1\x0d\x0a\x0d\x0aa"),
	qr/ 201 /, 'first dav_methods');
like(http("DELETE /dav/new HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a"),
	qr/ 204 /, 'second dav_methods');

like(http_get('/userid'), qr/Set-Cookie: .*; secure; httponly/i, 'both userid_flags');

like(referer('a'), qr/invalid:;/, 'first valid_referers');
like(referer('b'), qr/invalid:;/, 'second valid_referers');
like(referer('c'), qr/invalid:1;/, 'neither valid_referers');

like(http_get('/index/'), qr/ 200 .*body/s, 'first index');

sub via {
	my ($uri) = @_;
	return http("GET $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0aConnection: close\x0d\x0a"
		. "Via: 1.1 a\x0d\x0aAccept-Encoding: gzip\x0d\x0a\x0d\x0a");
}

sub agent {
	my ($uri, $agent) = @_;
	return http("GET $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0aConnection: close\x0d\x0a"
		. "User-Agent: $agent\x0d\x0aAccept-Encoding: gzip\x0d\x0a\x0d\x0a");
}

sub referer {
	my ($name) = @_;
	return http("GET /referer HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
		. "Referer: http://$name.example/\x0d\x0a\x0d\x0a");
}

sub post {
	my ($uri) = @_;
	return http("POST $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0aContent-Length: 0\x0d\x0a\x0d\x0a");
}

sub expanded {
	my ($t, $text) = @_;
	$text =~ s/127\.0\.0\.1:(8\d\d\d)(?!\d)/'127.0.0.1:' . port($1)/ge;
	return $text;
}

sub checked {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\nevents { }\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return $t->read_file('test.err');
}
