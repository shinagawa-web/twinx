#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy cache rewrite/)
	->has_daemon('openssl')->plan(91);

###############################################################################

# what nginx refuses: a name, and what is in the http block or, if it is in
# braces, all of the file; or in a server block

my @http = (
	'no events section' => '{ http { server { listen 127.0.0.1:8080; } } }',
	'upstream without servers' => 'upstream u { }',
	'upstream with backup servers only' => 'upstream u { server 127.0.0.1:8081 backup; }',
	'upstream server of no weight' => 'upstream u { server 127.0.0.1:8081 weight=0; }',
	'upstream server with port 0' => 'upstream u { server 127.0.0.1:0; }',
	'error_page with an invalid code to answer' => 'error_page 404 =x /a;',
	'error_page 499' => 'error_page 499 /a;',
	'two default servers' => 'server { listen 127.0.0.1:8080 default_server; }'
		. ' server { listen 127.0.0.1:8080 default_server; }',
	'options of a listen given twice' => 'server { listen 127.0.0.1:8080 backlog=10; }'
		. ' server { listen 127.0.0.1:8080 backlog=10; }',
	'listen with port 0' => 'server { listen 127.0.0.1:0; }',
	'unknown listen parameter' => 'server { listen 127.0.0.1:8080 nosuch; }',
	'listen setfib, which Linux has not'
		=> 'server { listen 127.0.0.1:8080 setfib=1; }',
	'listen so_keepalive not a time' => 'server { listen 127.0.0.1:8080 so_keepalive=x; }',
	'listen so_keepalive of zeros' => 'server { listen 127.0.0.1:8080 so_keepalive=0:0:0; }',
	'listen rcvbuf not a size' => 'server { listen 127.0.0.1:8080 rcvbuf=abc; }',
	'listen sndbuf in gigabytes' => 'server { listen 127.0.0.1:8080 sndbuf=1g; }',
	'listen fastopen below 0' => 'server { listen 127.0.0.1:8080 fastopen=-1; }',
	'multipath of a listen given twice' => 'server { listen 127.0.0.1:8080 multipath; }'
		. ' server { listen 127.0.0.1:8080 multipath; }',
	'time with units in a wrong order' => 'keepalive_timeout 30s1m;',
	'proxy_cache_path loader_files with a sign'
		=> 'proxy_cache_path c keys_zone=A:1m loader_files=+5;',
	'proxy_cache_path loader_sleep in years'
		=> 'proxy_cache_path c keys_zone=A:1m loader_sleep=1y;',
	'proxy_cache_path manager_threshold with units in a wrong order'
		=> 'proxy_cache_path c keys_zone=A:1m manager_threshold=5ms10s;',
	'ssl_session_cache builtin: not a number' => 'ssl_session_cache builtin:1k;',
	'unknown add_header parameter' => 'add_header X-A b c;',
	'unknown syslog parameter'
		=> 'error_log syslog:server=127.0.0.1,nosuch;',	'use of a method Linux has not'
		=> '{ events { use kqueue; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'use given twice' => '{ events { use epoll; use epoll; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'multi_accept not on or off' => '{ events { multi_accept yes; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'accept_mutex not on or off' => '{ events { accept_mutex 1; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'worker_cpu_affinity mask not of 0 and 1'
		=> '{ worker_cpu_affinity 0102; events { } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'worker_cpu_affinity auto with two masks'
		=> '{ worker_cpu_affinity auto 01 10; events { } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'gzip_comp_level above 9' => 'gzip_comp_level 10;',
	'gzip_comp_level not a number' => 'gzip_comp_level x;',
	'gzip_buffers of no buffers' => 'gzip_buffers 0 8k;',
	'gzip_buffers size not a size' => 'gzip_buffers 16 x;',
	'unknown gzip_proxied value' => 'gzip_proxied no_cache;',
	'gzip_disable of an invalid regex' => 'gzip_disable "MSIE [";',
	'etag not on or off' => 'etag yes;',
	'use poll, which the reference nginx is built without'
		=> '{ events { use poll; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'use select, which the reference nginx is built without'
		=> '{ events { use select; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'reset_timedout_connection not on or off' => 'reset_timedout_connection yes;',
	'aio sendfile' => 'aio sendfile;',
	'aio in a thread pool not defined' => 'aio threads=nosuch;',
	'aio_write not on or off' => 'aio_write yes;',
	'ssl_buffer_size not a size' => 'ssl_buffer_size x;',
	'ssl_buffer_size below 0' => 'ssl_buffer_size -1;',
	'ssl_buffer_size in gigabytes' => 'ssl_buffer_size 1g;',
	'ssl_buffer_size of two values' => 'ssl_buffer_size 4k 4k;',
	'ssl_early_data not on or off' => 'ssl_early_data yes;',
	'open_file_cache max=0' => 'open_file_cache max=0;',
	'open_file_cache without max' => 'open_file_cache inactive=10s;',
	'unknown open_file_cache parameter' => 'open_file_cache max=10 foo=1;',
	'open_file_cache inactive not a time' => 'open_file_cache off inactive=x;',
	'open_file_cache_valid not a time' => 'open_file_cache_valid x;',
	'open_file_cache_min_uses not a number' => 'open_file_cache_min_uses x;',
	'open_file_cache_errors not on or off' => 'open_file_cache_errors maybe;',
	'uninitialized_variable_warn not on or off' => 'uninitialized_variable_warn yes;',
	'http2_max_requests of two values' => 'http2_max_requests 1 2;',
	'ssl_dhparam of a missing file, in a server that does TLS'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam nosuch.pem; }',
	'ssl_dhparam of 1024 bits, which OpenSSL finds too small'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam dh1024.pem; }',
	'ssl_dhparam of a certificate'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam cert.pem; }',
	'ssl_dhparam of an empty file'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam empty.pem; }',
	'server name too long for server_names_hash_bucket_size'
		=> 'server { listen 127.0.0.1:8080; server_name ' . ('a' x 200) . '; }',
	'server_names_hash_max_size 0'
		=> 'server_names_hash_max_size 0;'
		. ' server { listen 127.0.0.1:8080; server_name a; }',
	'types_hash_max_size 0' => 'types_hash_max_size 0;',
	'types_hash_max_size not a number' => 'types_hash_max_size x;',
	'proxy_headers_hash_max_size 0' => 'proxy_headers_hash_max_size 0;',
	'proxy_headers_hash_max_size not a number' => 'proxy_headers_hash_max_size x;',
	'proxy_headers_hash_bucket_size 0' => 'proxy_headers_hash_bucket_size 0;',
	'proxy_headers_hash_bucket_size not a size' => 'proxy_headers_hash_bucket_size x;',
	'variables_hash_max_size 0' => 'variables_hash_max_size 0;',
	'variables_hash_max_size not a number' => 'variables_hash_max_size x;',
	'variables_hash_bucket_size 0' => 'variables_hash_bucket_size 0;',
	'variables_hash_bucket_size not a size' => 'variables_hash_bucket_size x;',
	'map_hash_bucket_size 0' => 'map_hash_bucket_size 0; map $uri $m { /a 1; }',
	'map_hash_bucket_size not a size' => 'map_hash_bucket_size x;',
	'map key too long for map_hash_bucket_size'
		=> 'map $uri $m { /' . ('a' x 100) . ' 1; }',
);

my @server = (
	'empty regex in server_name' => 'server_name ~;',
	'wildcard in server_name not before a dot' => 'server_name *a;',
	'location outside its parent' => 'location /a { location /b { } }',
	'location outside its parent, deeper'
		=> 'location /a { location /ab { location /a { } } }',
	'location in an exact one' => 'location = /a { location /a/b { } }',
	'location in a named one' => 'location @a { location /b { } }',
	'named location in another' => 'location /a { location @b { } }',
	'rewrite with an empty replacement' => 'rewrite ^ "";',
	'proxy_pass with port 0' => 'location / { proxy_pass http://127.0.0.1:0; }',
	'proxy_pass with an uri in limit_except'
		=> 'location / { limit_except GET { proxy_pass http://127.0.0.1:8081/a; } }',
	'proxy_pass with an uri in if'
		=> 'location / { if ($uri) { proxy_pass http://127.0.0.1:8081/a; } }',
	'ssl_buffer_size in a location' => 'location / { ssl_buffer_size 4k; }',
	'http2_max_field_size in a location'
		=> 'location / { http2_max_field_size 8k; }',
);

# files for ssl_dhparam: DH parameters of 1024 bits, which nginx refuses at
# OpenSSL's default security level 2, a certificate and an empty file, which
# hold no DH parameters; nginx reads them only in a server that does TLS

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
	. "-out $d/cert.pem -keyout $d/cert.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";
system("openssl dhparam -dsaparam -out $d/dh1024.pem 1024 >>$d/openssl.out 2>&1") == 0
	or die "Can't create DH parameters: $!\n";
$t->write_file('empty.pem', '');

# each on a port of its own, for what starts may not have closed the last yet

my $port = 8100;

while (my ($name, $conf) = splice @http, 0, 2) {
	is(start($t, $port++, $conf =~ /^\{(.*)\}$/ ? $1 : "events { } http { %%TEST_GLOBALS_HTTP%% $conf"
		. ' server { listen 127.0.0.1:8080; } }'), 'refused', $name);
}

while (my ($name, $conf) = splice @server, 0, 2) {
	is(start($t, $port++, 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. " server { listen 127.0.0.1:8080; $conf } }"), 'refused', $name);
}

# and what it does not

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081 down;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost localhost;

        error_page 404 /a;
        error_page 404 /b;

        location ~ ^/a { return 200 "SEE-THIS"; return 404; }
        location ~ ^/a { }
        location @a { }
        location @a { }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        # not read, for this server does not do TLS
        ssl_dhparam dh1024.pem;
    }
}

END

$t->run();

like(http_get('/a'), qr/SEE-THIS$/, 'accepted');

###############################################################################

# whether a server starts with a configuration: "refused" or "accepted"

sub start {
	my ($t, $port, $conf) = @_;
	my $d = $t->testdir();

	$conf =~ s/127\.0\.0\.1:8080/127.0.0.1:$port/g;
	$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', '/dev/null';
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		return 'refused' if waitpid($pid, WNOHANG) != 0;
		last if -s "$d/nginx.pid";
		select undef, undef, undef, 0.01;
	}

	for (1 .. 500) {
		kill 'TERM', $pid;
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";
	return 'accepted';
}

###############################################################################
