#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v2 http_v3 proxy cache rewrite/)
	->has_daemon('openssl');

my @http = (
	'no events section' => '{ http { server { listen 127.0.0.1:8080; } } }',
	'no "events" section in configuration',
	'upstream without servers' => 'upstream u { }',
	'no servers are inside upstream',
	'upstream with backup servers only' => 'upstream u { server 127.0.0.1:8081 backup; }',
	'no servers in upstream "u"',
	'upstream server of no weight' => 'upstream u { server 127.0.0.1:8081 weight=0; }',
	'invalid parameter "weight=0"',
	'upstream server with port 0' => 'upstream u { server 127.0.0.1:0; }',
	'invalid port in upstream "127.0.0.1:0"',
	'error_page with an invalid code to answer' => 'error_page 404 =x /a;',
	'invalid value "=x"',
	'error_page 499' => 'error_page 499 /a;',
	'invalid value "499"',
	'two default servers' => 'server { listen 127.0.0.1:8080 default_server; }'
		. ' server { listen 127.0.0.1:8080 default_server; }',
	'a duplicate default server for 127.0.0.1:8080',
	'options of a listen given twice' => 'server { listen 127.0.0.1:8080 backlog=10; }'
		. ' server { listen 127.0.0.1:8080 backlog=10; }',
	'duplicate listen options for 127.0.0.1:8080',
	'listen with port 0' => 'server { listen 127.0.0.1:0; }',
	'invalid port in "127.0.0.1:0" of the "listen" directive',
	'unknown listen parameter' => 'server { listen 127.0.0.1:8080 nosuch; }',
	'invalid parameter "nosuch"',
	'listen setfib, which Linux has not'
		=> 'server { listen 127.0.0.1:8080 setfib=1; }',
	'invalid parameter "setfib=1"',
	'listen so_keepalive not a time' => 'server { listen 127.0.0.1:8080 so_keepalive=x; }',
	'invalid so_keepalive value: "x"',
	'listen so_keepalive of zeros' => 'server { listen 127.0.0.1:8080 so_keepalive=0:0:0; }',
	'invalid so_keepalive value: "0:0:0"',
	'listen rcvbuf not a size' => 'server { listen 127.0.0.1:8080 rcvbuf=abc; }',
	'invalid rcvbuf "rcvbuf=abc"',
	'listen sndbuf in gigabytes' => 'server { listen 127.0.0.1:8080 sndbuf=1g; }',
	'invalid sndbuf "sndbuf=1g"',
	'listen fastopen below 0' => 'server { listen 127.0.0.1:8080 fastopen=-1; }',
	'invalid fastopen "fastopen=-1"',
	'multipath of a listen given twice' => 'server { listen 127.0.0.1:8080 multipath; }'
		. ' server { listen 127.0.0.1:8080 multipath; }',
	'duplicate listen options for 127.0.0.1:8080',
	'time with units in a wrong order' => 'keepalive_timeout 30s1m;',
	'"keepalive_timeout" directive invalid value',
	'proxy_cache_path loader_files with a sign'
		=> 'proxy_cache_path c keys_zone=A:1m loader_files=+5;',
	'invalid loader_files value "loader_files=+5"',
	'proxy_cache_path loader_sleep in years'
		=> 'proxy_cache_path c keys_zone=A:1m loader_sleep=1y;',
	'invalid loader_sleep value "loader_sleep=1y"',
	'proxy_cache_path manager_threshold with units in a wrong order'
		=> 'proxy_cache_path c keys_zone=A:1m manager_threshold=5ms10s;',
	'invalid manager_threshold value "manager_threshold=5ms10s"',
	'ssl_session_cache builtin: not a number' => 'ssl_session_cache builtin:1k;',
	'invalid session cache "builtin:1k"',
	'unknown add_header parameter' => 'add_header X-A b c;',
	'invalid parameter "c"',
	'unknown syslog parameter'
		=> 'error_log syslog:server=127.0.0.1,nosuch;',
	'unknown syslog parameter "nosuch"',
	'use of a method Linux has not'
		=> '{ events { use kqueue; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid event type "kqueue"',
	'use given twice' => '{ events { use epoll; use epoll; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'"use" directive is duplicate',
	'multi_accept not on or off' => '{ events { multi_accept yes; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid value "yes" in "multi_accept" directive, it must be "on" or "off"',
	'accept_mutex not on or off' => '{ events { accept_mutex 1; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid value "1" in "accept_mutex" directive, it must be "on" or "off"',
	'worker_cpu_affinity mask not of 0 and 1'
		=> '{ worker_cpu_affinity 0102; events { } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid character "2" in "worker_cpu_affinity"',
	'worker_cpu_affinity auto with two masks'
		=> '{ worker_cpu_affinity auto 01 10; events { } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid number of arguments in "worker_cpu_affinity" directive',
	'gzip_comp_level above 9' => 'gzip_comp_level 10;',
	'value must be between 1 and 9',
	'gzip_comp_level not a number' => 'gzip_comp_level x;',
	'"gzip_comp_level" directive invalid number',
	'gzip_buffers of no buffers' => 'gzip_buffers 0 8k;',
	'"gzip_buffers" directive invalid value',
	'gzip_buffers size not a size' => 'gzip_buffers 16 x;',
	'"gzip_buffers" directive invalid value',
	'unknown gzip_proxied value' => 'gzip_proxied no_cache;',
	'invalid value "no_cache"',
	'gzip_disable of an invalid regex' => 'gzip_disable "MSIE [";',
	'pcre2_compile() failed: missing terminating ] for character class in "MSIE ["',
	'etag not on or off' => 'etag yes;',
	'invalid value "yes" in "etag" directive, it must be "on" or "off"',
	'use poll, which the reference nginx is built without'
		=> '{ events { use poll; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid event type "poll"',
	'use select, which the reference nginx is built without'
		=> '{ events { use select; } http { %%TEST_GLOBALS_HTTP%% server { listen 127.0.0.1:8080; } }}',
	'invalid event type "select"',
	'reset_timedout_connection not on or off' => 'reset_timedout_connection yes;',
	'invalid value "yes" in "reset_timedout_connection" directive, it must be "on" or "off"',
	'aio sendfile' => 'aio sendfile;',
	'"aio" directive invalid value',
	'aio in a thread pool not defined' => 'aio threads=nosuch;',
	'unknown thread pool "nosuch"',
	'aio_write not on or off' => 'aio_write yes;',
	'invalid value "yes" in "aio_write" directive, it must be "on" or "off"',
	'ssl_buffer_size not a size' => 'ssl_buffer_size x;',
	'"ssl_buffer_size" directive invalid value',
	'ssl_buffer_size below 0' => 'ssl_buffer_size -1;',
	'"ssl_buffer_size" directive invalid value',
	'ssl_buffer_size in gigabytes' => 'ssl_buffer_size 1g;',
	'"ssl_buffer_size" directive invalid value',
	'ssl_buffer_size of two values' => 'ssl_buffer_size 4k 4k;',
	'invalid number of arguments in "ssl_buffer_size" directive',
	'ssl_early_data not on or off' => 'ssl_early_data yes;',
	'invalid value "yes" in "ssl_early_data" directive, it must be "on" or "off"',
	'open_file_cache max=0' => 'open_file_cache max=0;',
	'invalid "open_file_cache" parameter "max=0"',
	'open_file_cache without max' => 'open_file_cache inactive=10s;',
	'"open_file_cache" must have the "max" parameter',
	'unknown open_file_cache parameter' => 'open_file_cache max=10 foo=1;',
	'invalid "open_file_cache" parameter "foo=1"',
	'open_file_cache inactive not a time' => 'open_file_cache off inactive=x;',
	'invalid "open_file_cache" parameter "inactive=x"',
	'open_file_cache_valid not a time' => 'open_file_cache_valid x;',
	'"open_file_cache_valid" directive invalid value',
	'open_file_cache_min_uses not a number' => 'open_file_cache_min_uses x;',
	'"open_file_cache_min_uses" directive invalid number',
	'open_file_cache_errors not on or off' => 'open_file_cache_errors maybe;',
	'invalid value "maybe" in "open_file_cache_errors" directive, it must be "on" or "off"',
	'uninitialized_variable_warn not on or off' => 'uninitialized_variable_warn yes;',
	'invalid value "yes" in "uninitialized_variable_warn" directive, it must be "on" or "off"',
	'http2_max_requests of two values' => 'http2_max_requests 1 2;',
	'invalid number of arguments in "http2_max_requests" directive',
	'ssl_dhparam of a missing file, in a server that does TLS'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam nosuch.pem; }',
	'BIO_new_file("%%TESTDIR%%/nosuch.pem") failed (SSL: error:80000002:system library::No such file or directory:calling fopen(%%TESTDIR%%/nosuch.pem, r) error:10000080:BIO routines::no such file)',
	'ssl_dhparam of 1024 bits, which OpenSSL finds too small'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam dh1024.pem; }',
	'SSL_CTX_set_tmp_dh("%%TESTDIR%%/dh1024.pem") failed (SSL: error:0A00018A:SSL routines::dh key too small)',
	'ssl_dhparam of a certificate'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam cert.pem; }',
	'PEM_read_bio_DHparams("%%TESTDIR%%/cert.pem") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)',
	'ssl_dhparam of an empty file'
		=> 'server { listen 127.0.0.1:8081 ssl; ssl_reject_handshake on;'
		. ' ssl_dhparam empty.pem; }',
	'PEM_read_bio_DHparams("%%TESTDIR%%/empty.pem") failed (SSL: error:0480006C:PEM routines::no start line:Expecting: DH PARAMETERS)',
	'server name too long for server_names_hash_bucket_size'
		=> 'server { listen 127.0.0.1:8080; server_name ' . ('a' x 200) . '; }',
	'could not build server_names_hash, you should increase server_names_hash_bucket_size: 64',
	'server_names_hash_max_size 0'
		=> 'server_names_hash_max_size 0;'
		. ' server { listen 127.0.0.1:8080; server_name a; }',
	'could not build server_names_hash, you should increase server_names_hash_max_size: 0',
	'types_hash_max_size 0' => 'types_hash_max_size 0;',
	'could not build types_hash, you should increase types_hash_max_size: 0',
	'types_hash_max_size not a number' => 'types_hash_max_size x;',
	'"types_hash_max_size" directive invalid number',
	'proxy_headers_hash_max_size 0' => 'proxy_headers_hash_max_size 0;',
	'could not build proxy_headers_hash, you should increase proxy_headers_hash_max_size: 0',
	'proxy_headers_hash_max_size 0 in a later server, without proxy_set_header in http'
		=> 'server { listen 127.0.0.1:8080; }'
		. ' server { listen 127.0.0.1:8080; proxy_headers_hash_max_size 0; }',
	'could not build proxy_headers_hash, you should increase proxy_headers_hash_max_size: 0',
	'proxy_headers_hash_max_size not a number' => 'proxy_headers_hash_max_size x;',
	'"proxy_headers_hash_max_size" directive invalid number',
	'proxy_headers_hash_bucket_size 0' => 'proxy_headers_hash_bucket_size 0;',
	'could not build proxy_headers_hash, you should increase proxy_headers_hash_bucket_size: 0',
	'proxy_headers_hash_bucket_size not a size' => 'proxy_headers_hash_bucket_size x;',
	'"proxy_headers_hash_bucket_size" directive invalid number',
	'variables_hash_max_size 0' => 'variables_hash_max_size 0;',
	'could not build variables_hash, you should increase variables_hash_max_size: 0',
	'variables_hash_max_size not a number' => 'variables_hash_max_size x;',
	'"variables_hash_max_size" directive invalid number',
	'variables_hash_bucket_size 0' => 'variables_hash_bucket_size 0;',
	'could not build variables_hash, you should increase variables_hash_bucket_size: 0',
	'variables_hash_bucket_size not a size' => 'variables_hash_bucket_size x;',
	'"variables_hash_bucket_size" directive invalid number',
	'map_hash_bucket_size 0' => 'map_hash_bucket_size 0; map $uri $m { /a 1; }',
	'could not build map_hash, you should increase map_hash_bucket_size: 0',
	'map_hash_bucket_size not a size' => 'map_hash_bucket_size x;',
	'"map_hash_bucket_size" directive invalid number',
	'map key too long for map_hash_bucket_size'
		=> 'map $uri $m { /' . ('a' x 100) . ' 1; }',
	'could not build map_hash, you should increase map_hash_bucket_size: 64',
);

my @server = (
	'empty regex in server_name' => 'server_name ~;',
	'empty regex in server name "~"',
	'wildcard in server_name not before a dot' => 'server_name *a;',
	'server name "*a" is invalid',
	'location outside its parent' => 'location /a { location /b { } }',
	'location "/b" is outside location "/a"',
	'location outside its parent, deeper'
		=> 'location /a { location /ab { location /a { } } }',
	'location "/a" is outside location "/ab"',
	'location in an exact one' => 'location = /a { location /a/b { } }',
	'location "/a/b" cannot be inside the exact location "/a"',
	'location in a named one' => 'location @a { location /b { } }',
	'location "/b" cannot be inside the named location "@a"',
	'named location in another' => 'location /a { location @b { } }',
	'named location "@b" can be on the server level only',
	'rewrite with an empty replacement' => 'rewrite ^ "";',
	'empty replacement',
	'proxy_pass with port 0' => 'location / { proxy_pass http://127.0.0.1:0; }',
	'invalid port in upstream "127.0.0.1:0"',
	'proxy_pass with an uri in limit_except'
		=> 'location / { limit_except GET { proxy_pass http://127.0.0.1:8081/a; } }',
	'"proxy_pass" cannot have URI part in location given by regular expression, or inside named location, or inside "if" statement, or inside "limit_except" block',
	'proxy_pass with an uri in if'
		=> 'location / { if ($uri) { proxy_pass http://127.0.0.1:8081/a; } }',
	'"proxy_pass" cannot have URI part in location given by regular expression, or inside named location, or inside "if" statement, or inside "limit_except" block',
	'ssl_buffer_size in a location' => 'location / { ssl_buffer_size 4k; }',
	'"ssl_buffer_size" directive is not allowed here',
	'http2_max_field_size in a location'
		=> 'location / { http2_max_field_size 8k; }',
	'"http2_max_field_size" directive is not allowed here',
);

my @texts = (
	'accept_mutex not on or off' => '{ events { accept_mutex 1; } }',
	'emerg invalid value "1" in "accept_mutex" directive, it must be "on" or "off"',
	'accept_mutex_delay with a sign' => '{ events { accept_mutex_delay +5; } }',
	'emerg "accept_mutex_delay" directive invalid value',
	'multi_accept given twice' => '{ events { multi_accept ON; multi_accept off; } }',
	'emerg "multi_accept" directive is duplicate',
	'multi_accept not on or off, with its text' => '{ events { multi_accept yes; } }',
	'emerg invalid value "yes" in "multi_accept" directive, it must be "on" or "off"',
	'accept_mutex given twice' => '{ events { accept_mutex on; accept_mutex on; } }',
	'emerg "accept_mutex" directive is duplicate',
	'use given twice, with its text' => '{ events { use epoll; use nosuch; } }',
	'emerg "use" directive is duplicate',
	'use of an unknown method' => '{ events { use nosuch; } }',
	'emerg invalid event type "nosuch"',
	'use of a method Linux has not, with its text' => '{ events { use kqueue; } }',
	'emerg invalid event type "kqueue"',
	'use select, which the reference nginx is built without, with its text'
		=> '{ events { use select; } }',
	'emerg invalid event type "select"',
	'epoll_events with a sign' => '{ events { epoll_events +1; } }',
	'emerg "epoll_events" directive invalid number',
	'worker_aio_requests too large'
		=> '{ events { worker_aio_requests 99999999999999999999; } }',
	'emerg "worker_aio_requests" directive invalid number',
	'use in capitals' => '{ events { use EPOLL; } }',
	'emerg invalid event type "EPOLL"',
	'lock_file given twice' => '{ lock_file a; lock_file b; events { } }',
	'emerg "lock_file" directive is duplicate',
	'debug_points not stop or abort' => '{ debug_points x; events { } }',
	'emerg invalid value "x"',
	'debug_points in capitals, then again'
		=> '{ debug_points STOP; debug_points abort; events { } }',
	'emerg "debug_points" directive is duplicate',
	'pcre_jit not on or off' => '{ pcre_jit yes; events { } }',
	'emerg invalid value "yes" in "pcre_jit" directive, it must be "on" or "off"',
	'thread_pool given twice' => '{ thread_pool p threads=1; thread_pool p threads=2; events { } }',
	'emerg duplicate thread pool "p"',
	'thread_pool of no threads' => '{ thread_pool p threads=0; events { } }',
	'emerg invalid threads value "threads=0"',
	'thread_pool threads not a number' => '{ thread_pool p threads=x; events { } }',
	'emerg invalid threads value "threads=x"',
	'thread_pool max_queue not a number'
		=> '{ thread_pool p threads=1 max_queue=x; events { } }',
	'emerg invalid max_queue value "max_queue=x"',
	'thread_pool without threads' => '{ thread_pool p max_queue=1; events { } }',
	'emerg "thread_pool" must have "threads" parameter',
	'aio in a thread pool not defined, said' => 'aio threads=nosuch;',
	'emerg unknown thread pool "nosuch"',
	'read_ahead in gigabytes' => 'read_ahead 2g;',
	'emerg "read_ahead" directive invalid value',
	'open_file_cache_events not on or off' => 'open_file_cache_events Yes;',
	'emerg invalid value "Yes" in "open_file_cache_events" directive, it must be "on" or "off"',
	'connection_pool_size not a multiple of 16' => 'connection_pool_size 120;',
	'emerg the pool size must be a multiple of 16',
	'connection_pool_size below 112' => 'connection_pool_size 96;',
	'emerg the pool size must be no less than 112',
	'connection_pool_size above the large_client_header_buffers size'
		=> 'connection_pool_size 16k; server { listen 127.0.0.1:8080; }',
	'emerg the "large_client_header_buffers" size must be equal to or greater than "connection_pool_size"',
	'connection_pool_size given twice' => 'connection_pool_size 512; connection_pool_size 512;',
	'emerg "connection_pool_size" directive is duplicate',
	'request_pool_size with a sign' => 'request_pool_size +4k;',
	'emerg "request_pool_size" directive invalid value',
	'request_pool_size given twice' => 'request_pool_size 4k; request_pool_size 4k;',
	'emerg "request_pool_size" directive is duplicate',
	'http2_pool_size not a multiple of 16' => 'http2_pool_size 1000;',
	'emerg the pool size must be a multiple of 16',
	'http2_recv_buffer_size of 16 bytes' => 'http2_recv_buffer_size 16;',
	'emerg "http2_recv_buffer_size" directive value is too small',
	'http2_streams_index_size with a sign' => 'http2_streams_index_size +4;',
	'emerg "http2_streams_index_size" directive invalid number',
	'http2_streams_index_size not a power of two' => 'http2_streams_index_size 3;',
	'emerg "http2_streams_index_size" directive must be a power of two',
	'gzip_buffers number with a sign' => 'gzip_buffers +4 8k;',
	'emerg "gzip_buffers" directive invalid value',
	'gunzip_buffers of 0 bytes' => 'gunzip_buffers 4 0;',
	'emerg "gunzip_buffers" directive invalid value',
	'output_buffers number with a sign' => 'output_buffers +2 32k;',
	'emerg "output_buffers" directive invalid value',
	'output_buffers of no buffers' => 'output_buffers 0 32k;',
	'emerg "output_buffers" directive invalid value',
	'output_buffers of 0 bytes' => 'output_buffers 2 0;',
	'emerg "output_buffers" directive invalid value',
	'output_buffers given twice' => 'output_buffers 2 32k; output_buffers 2 32k;',
	'emerg "output_buffers" directive is duplicate',
	'ssi_min_file_chunk in gigabytes' => 'ssi_min_file_chunk 1g;',
	'emerg "ssi_min_file_chunk" directive invalid value',
	'client_body_in_single_buffer not on or off'
		=> 'client_body_in_single_buffer yes;',
	'emerg invalid value "yes" in "client_body_in_single_buffer" directive, it must be "on" or "off"',
	'client_body_in_single_buffer given twice'
		=> 'client_body_in_single_buffer on; client_body_in_single_buffer off;',
	'emerg "client_body_in_single_buffer" directive is duplicate',
	'unknown ssl_protocols value' => 'ssl_protocols TLSv1.2 TLSv1.4;',
	'emerg invalid value "TLSv1.4"',
	'ssl_protocols value given twice' => 'ssl_protocols TLSv1.2 tlsv1.2;',
	'warn duplicate value "tlsv1.2"',
	'ssl_protocols value given again in another ssl_protocols'
		=> 'server { ssl_protocols TLSv1; ssl_protocols TLSv1.3 TLSv1; }',
	'warn duplicate value "TLSv1"',
	'unknown ssl_protocols value in stream'
		=> '{ events { } stream { ssl_protocols SSLv4; } }',
	'emerg invalid value "SSLv4"',
	'ssl_protocols value given again in stream'
		=> '{ events { } stream { ssl_protocols TLSv1.2; ssl_protocols TLSv1.2; } }',
	'warn duplicate value "TLSv1.2"',
	'unknown ssl_protocols value in mail'
		=> '{ events { } mail { ssl_protocols TLS; } }',
	'emerg invalid value "TLS"',
	'ssl_protocols value given twice in mail'
		=> '{ events { } mail { ssl_protocols TLSv1.3 TLSv1.3; } }',
	'warn duplicate value "TLSv1.3"',
	'ssl_session_timeout not a time' => 'ssl_session_timeout x;',
	'emerg "ssl_session_timeout" directive invalid value',
	'ssl_session_timeout not a time in mail'
		=> '{ events { } mail { ssl_session_timeout 1x; } }',
	'emerg "ssl_session_timeout" directive invalid value',
	'proxy_ssl_protocols value given again in another proxy_ssl_protocols'
		=> 'proxy_ssl_protocols TLSv1.2; proxy_ssl_protocols TLSv1.3 TLSv1.2;',
	'warn duplicate value "TLSv1.2"',
	'grpc_ssl_protocols value given twice' => 'grpc_ssl_protocols TLSv1.3 tlsv1.3;',
	'warn duplicate value "tlsv1.3"',
	'uwsgi_ssl_protocols value given again in a location'
		=> 'server { location / { uwsgi_ssl_protocols TLSv1; uwsgi_ssl_protocols TLSv1; } }',
	'warn duplicate value "TLSv1"',
	'proxy_ssl_protocols value given again in stream'
		=> '{ events { } stream { proxy_ssl_protocols TLSv1.2; proxy_ssl_protocols TLSv1.2; } }',
	'warn duplicate value "TLSv1.2"',
	'map_hash_bucket_size in kilobytes' => 'map_hash_bucket_size 1k;',
	'emerg "map_hash_bucket_size" directive invalid number',
	'types_hash_max_size with a sign' => 'types_hash_max_size +1024;',
	'emerg "types_hash_max_size" directive invalid number',
	'server_names_hash_max_size not a number' => 'server_names_hash_max_size x;',
	'emerg "server_names_hash_max_size" directive invalid number',
	'referer_hash_bucket_size in kilobytes'
		=> 'server { location / { referer_hash_bucket_size 1k; } }',
	'emerg "referer_hash_bucket_size" directive invalid number',
	'proxy_headers_hash_bucket_size with a sign' => 'proxy_headers_hash_bucket_size +64;',
	'emerg "proxy_headers_hash_bucket_size" directive invalid number',
	'variables_hash_max_size with a sign' => 'variables_hash_max_size +1024;',
	'emerg "variables_hash_max_size" directive invalid number',
	'stream server_names_hash_bucket_size in kilobytes'
		=> '{ events { } stream { server_names_hash_bucket_size 1k; } }',
	'emerg "server_names_hash_bucket_size" directive invalid number',
	'stream server_names_hash_max_size with a sign'
		=> '{ events { } stream { server_names_hash_max_size +512; } }',
	'emerg "server_names_hash_max_size" directive invalid number',
	'stream server_names_hash_max_size 0'
		=> '{ events { } stream { server_names_hash_max_size 0;'
		. ' server { listen 127.0.0.1:8090; server_name a; return x; }'
		. ' server { listen 127.0.0.1:8090; server_name b; return x; } } }',
	'emerg could not build server_names_hash, you should increase server_names_hash_max_size: 0',
	'stream server name too long for server_names_hash_bucket_size'
		=> '{ events { } stream {'
		. ' server { listen 127.0.0.1:8090; server_name ' . ('a' x 47) . '; return x; }'
		. ' server { listen 127.0.0.1:8090; server_name b; return x; } } }',
	'emerg could not build server_names_hash, you should increase server_names_hash_bucket_size: 64',
	'server names that fit no server_names_hash_max_size'
		=> 'server_names_hash_max_size 1;'
		. ' server { listen 127.0.0.1:8080; server_name a b c d; }'
		. ' server { listen 127.0.0.1:8080; server_name e f g; }',
	'warn could not build optimal server_names_hash, you should increase either server_names_hash_max_size: 1 or server_names_hash_bucket_size: 64; ignoring server_names_hash_bucket_size',
	'wildcard server names that fit no server_names_hash_max_size'
		=> 'server_names_hash_max_size 1;'
		. ' server { listen 127.0.0.1:8080; server_name *.a.com *.b.com; }'
		. ' server { listen 127.0.0.1:8080; server_name *.c.com *.d.com; }',
	'warn could not build optimal server_names_hash, you should increase either server_names_hash_max_size: 1 or server_names_hash_bucket_size: 64; ignoring server_names_hash_bucket_size',
	'types_hash and server_names_hash both too small'
		=> 'server_names_hash_max_size 0; types_hash_max_size 0;'
		. ' server { listen 127.0.0.1:8080; } server { listen 127.0.0.1:8080; }',
	'emerg could not build types_hash, you should increase types_hash_max_size: 0',
	'type too long for types_hash_bucket_size'
		=> 'server { types { a/b ' . ('e' x 47) . '; } }',
	'emerg could not build types_hash, you should increase types_hash_bucket_size: 64',
	'types that fit no types_hash_max_size'
		=> 'types_hash_max_size 1; types { a/b a b c d e f g; } server { }',
	'warn could not build optimal types_hash, you should increase either types_hash_max_size: 1 or types_hash_bucket_size: 64; ignoring types_hash_bucket_size',
	'default types with types_hash_max_size 0 in a server'
		=> 'server { types_hash_max_size 0; }',
	'emerg could not build types_hash, you should increase types_hash_max_size: 0',
	'map keys that fit no map_hash_max_size'
		=> 'map_hash_max_size 1; map $uri $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; }',
	'warn could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size',
	'map hostnames that fit no map_hash_max_size'
		=> 'map_hash_max_size 1; map $host $m { hostnames; *.a.com 1; *.b.com 2; *.c.com 3; *.d.com 4; }',
	'warn could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size',
	'referers that fit no referer_hash_max_size'
		=> 'server { referer_hash_max_size 1; valid_referers *.a.com *.b.com *.c.com *.d.com; }',
	'warn could not build optimal referer_hash, you should increase either referer_hash_max_size: 1 or referer_hash_bucket_size: 64; ignoring referer_hash_bucket_size',
	'proxy_set_header name too long for proxy_headers_hash_bucket_size'
		=> 'server { proxy_set_header ' . ('X' x 47) . ' 1; }',
	'emerg could not build proxy_headers_hash, you should increase proxy_headers_hash_bucket_size: 64',
	'proxy headers that fit no proxy_headers_hash_max_size'
		=> 'server { location / { proxy_headers_hash_max_size 1; proxy_hide_header X-A; } }',
	'warn could not build optimal proxy_headers_hash, you should increase either proxy_headers_hash_max_size: 1 or proxy_headers_hash_bucket_size: 64; ignoring proxy_headers_hash_bucket_size',
	'proxy_cache headers that fit no proxy_headers_hash_max_size'
		=> 'proxy_cache_path c keys_zone=Z:1m;'
		. ' server { location / { proxy_headers_hash_max_size 1; proxy_cache Z; } }',
	'warn could not build optimal proxy_headers_hash, you should increase either proxy_headers_hash_max_size: 1 or proxy_headers_hash_bucket_size: 64; ignoring proxy_headers_hash_bucket_size',
	'valid_referers server_names before a server_name too long for referer_hash_bucket_size'
		=> 'server { valid_referers server_names; server_name ' . ('a' x 47) . '; }',
	'emerg could not build referer_hash, you should increase referer_hash_bucket_size: 64',
	'variable name too long for variables_hash_bucket_size'
		=> 'server { set $' . ('v' x 47) . ' 1; }',
	'emerg could not build variables_hash, you should increase variables_hash_bucket_size: 64',
	'stream variable name too long for variables_hash_bucket_size'
		=> '{ events { } stream { map $remote_addr $' . ('v' x 47) . ' { default 1; } } }',
	'emerg could not build variables_hash, you should increase variables_hash_bucket_size: 64',
	'variables of the reference build that fit no variables_hash_max_size'
		=> '{ events { } http { variables_hash_max_size 740; } stream { variables_hash_max_size 0; } }',
	'warn could not build optimal variables_hash, you should increase either variables_hash_max_size: 740 or variables_hash_bucket_size: 64; ignoring variables_hash_bucket_size'
		. "\n" . 'emerg could not build variables_hash, you should increase variables_hash_max_size: 0',
	'variables of the reference build that fit variables_hash_max_size'
		=> '{ events { } http { variables_hash_max_size 741; } stream { variables_hash_max_size 0; } }',
	'emerg could not build variables_hash, you should increase variables_hash_max_size: 0',
	'stream variables of the reference build that fit no variables_hash_max_size'
		=> '{ events { } stream { variables_hash_max_size 249; } http { variables_hash_max_size 0; } }',
	'warn could not build optimal variables_hash, you should increase either variables_hash_max_size: 249 or variables_hash_bucket_size: 64; ignoring variables_hash_bucket_size'
		. "\n" . 'emerg could not build variables_hash, you should increase variables_hash_max_size: 0',
	'stream variables of the reference build that fit variables_hash_max_size'
		=> '{ events { } stream { variables_hash_max_size 250; } http { variables_hash_max_size 0; } }',
	'emerg could not build variables_hash, you should increase variables_hash_max_size: 0',
	'stream variables_hash_max_size 0'
		=> '{ events { } stream { variables_hash_max_size 0; } }',
	'emerg could not build variables_hash, you should increase variables_hash_max_size: 0',
	'stream variables_hash_bucket_size too large'
		=> '{ events { } stream { variables_hash_bucket_size 65536; } }',
	'emerg could not build variables_hash, too large variables_hash_bucket_size: 65536',
	'types_hash_bucket_size too large' => 'types_hash_bucket_size 65536; server { }',
	'emerg could not build types_hash, too large types_hash_bucket_size: 65536',
	'proxy_headers_hash_bucket_size too large' => 'proxy_headers_hash_bucket_size 65536; server { }',
	'emerg could not build proxy_headers_hash, too large proxy_headers_hash_bucket_size: 65536',
	'map_hash_bucket_size too large' => 'map_hash_bucket_size 65536; map $uri $m { /a 1; }',
	'emerg could not build map_hash, too large map_hash_bucket_size: 65536',
	'variables_hash_bucket_size too large' => 'variables_hash_bucket_size 65536;',
	'emerg could not build variables_hash, too large variables_hash_bucket_size: 65536',
	'stream map key too long for map_hash_bucket_size'
		=> '{ events { } stream { map $remote_addr $m { ' . ('k' x 47) . ' 1; } } }',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'stream map_hash_max_size 0'
		=> '{ events { } stream { map_hash_max_size 0; map $remote_addr $m { a 1; } } }',
	'emerg could not build map_hash, you should increase map_hash_max_size: 0',
	'map hash error before a later invalid number'
		=> 'map $uri $m { /' . ('a' x 100) . ' 1; }'
		. ' server { location / { referer_hash_bucket_size 1k; } }',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'stream map hash error before a later invalid number'
		=> '{ events { } stream { map $remote_addr $m { ' . ('k' x 47) . ' 1; }'
		. ' variables_hash_max_size x; } }',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'map hash error before a later invalid keepalive_requests'
		=> 'map $uri $m { /' . ('a' x 100) . ' 1; }'
		. ' server { keepalive_requests x; }',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'stream map hash error before a later invalid proxy_next_upstream_tries'
		=> '{ events { } stream { map $remote_addr $m { ' . ('k' x 47) . ' 1; }'
		. ' server { listen 127.0.0.1:8090; proxy_next_upstream_tries x; } } }',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'map built before a later map_hash_bucket_size'
		=> 'map $uri $m { /' . ('a' x 50) . ' 1; } map_hash_bucket_size 128;',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'map_hash_bucket_size after a map'
		=> 'map $uri $m { /a 1; } map_hash_bucket_size 128;',
	'emerg "map_hash_bucket_size" directive is duplicate',
	'map_hash_max_size after a map'
		=> 'map $uri $m { /a 1; } map_hash_max_size 4096;',
	'emerg "map_hash_max_size" directive is duplicate',
	'stream map built before a later map_hash_bucket_size'
		=> '{ events { } stream { map $remote_addr $m { ' . ('k' x 50) . ' 1; }'
		. ' map_hash_bucket_size 128; } }',
	'emerg could not build map_hash, you should increase map_hash_bucket_size: 64',
	'stream map_hash_bucket_size after a map'
		=> '{ events { } stream { map $remote_addr $m { a 1; }'
		. ' map_hash_bucket_size 128; } }',
	'emerg "map_hash_bucket_size" directive is duplicate',
	'stream map_hash_max_size after a map'
		=> '{ events { } stream { map $remote_addr $m { a 1; }'
		. ' map_hash_max_size 4096; } }',
	'emerg "map_hash_max_size" directive is duplicate',
	'stream map keys that fit no map_hash_max_size'
		=> '{ events { } stream { map_hash_max_size 1;'
		. ' map $remote_addr $m { a 1; b 2; c 3; d 4; e 5; f 6; g 7; } } }',
	'warn could not build optimal map_hash, you should increase either map_hash_max_size: 1 or map_hash_bucket_size: 64; ignoring map_hash_bucket_size',
	'listen quic with fastopen' => 'server { listen 127.0.0.1:8080 quic fastopen=5; }',
	'emerg "listen" directive "fastopen" parameter is incompatible with "quic"',
	'listen quic with backlog' => 'server { listen 127.0.0.1:8080 quic backlog=511; }',
	'emerg "listen" directive "backlog" parameter is incompatible with "quic"',
	'listen quic with deferred' => 'server { listen 127.0.0.1:8080 quic deferred; }',
	'emerg "listen" directive "deferred" parameter is incompatible with "quic"',
	'listen quic with multipath' => 'server { listen 127.0.0.1:8080 quic multipath; }',
	'emerg "listen" directive "multipath" parameter is incompatible with "quic"',
	'listen quic with ssl' => 'server { listen 127.0.0.1:8080 quic ssl; }',
	'emerg "listen" directive "ssl" parameter is incompatible with "quic"',
	'listen quic with http2' => 'server { listen 127.0.0.1:8080 quic http2; }',
	'warn the "listen ... http2" directive is deprecated, use the "http2" directive instead'
		. "\n" . 'emerg "listen" directive "http2" parameter is incompatible with "quic"',
	'listen quic with so_keepalive' => 'server { listen 127.0.0.1:8080 quic so_keepalive=off; }',
	'emerg "listen" directive "so_keepalive" parameter is incompatible with "quic"',
	'listen quic with proxy_protocol' => 'server { listen 127.0.0.1:8080 quic proxy_protocol; }',
	'emerg "listen" directive "proxy_protocol" parameter is incompatible with "quic"',
	'stream listen udp with ssl'
		=> '{ events { } stream { server { listen 127.0.0.1:8080 udp ssl; proxy_pass 127.0.0.1:8081; } } }',
	'emerg "listen" directive "ssl" parameter is incompatible with "udp"',
	'stream listen udp with backlog'
		=> '{ events { } stream { server { listen 127.0.0.1:8080 udp backlog=10; proxy_pass 127.0.0.1:8081; } } }',
	'emerg "listen" directive "backlog" parameter is incompatible with "udp"',
	'buffered access_log with variables'
		=> 'access_log /tmp/$host.log combined buffer=4k;',
	'emerg buffered logs cannot have variables in name',
	'gzip access_log with variables'
		=> 'access_log /tmp/$host.log combined gzip;',
	'emerg buffered logs cannot have variables in name',
	'buffered access_log to syslog'
		=> 'access_log syslog:server=127.0.0.1 combined buffer=4k;',
	'emerg logs to syslog cannot be buffered',
	'gzip access_log to syslog'
		=> 'access_log syslog:server=127.0.0.1 combined gzip;',
	'emerg logs to syslog cannot be buffered',
	'buffered stream access_log with variables'
		=> '{ events { } stream { log_format f $remote_addr;'
		. ' access_log /tmp/$remote_addr.log f buffer=4k; } }',
	'emerg buffered logs cannot have variables in name',
	'gzip stream access_log with variables'
		=> '{ events { } stream { log_format f $remote_addr;'
		. ' access_log /tmp/$remote_addr.log f gzip; } }',
	'emerg buffered logs cannot have variables in name',
	'buffered stream access_log to syslog'
		=> '{ events { } stream { log_format f $remote_addr;'
		. ' access_log syslog:server=127.0.0.1 f buffer=4k; } }',
	'emerg logs to syslog cannot be buffered',
	'gzip stream access_log to syslog'
		=> '{ events { } stream { log_format f $remote_addr;'
		. ' access_log syslog:server=127.0.0.1 f gzip; } }',
	'emerg logs to syslog cannot be buffered',
	'access_log buffers of one file that differ'
		=> 'access_log a.log combined buffer=4k; access_log a.log combined buffer=8k;',
	'emerg access_log "a.log" already defined with conflicting parameters',
	'stream access_log gzip of one file that differs'
		=> '{ events { } stream { log_format f $remote_addr;'
		. ' access_log a.log f buffer=4k; access_log a.log f gzip buffer=4k; } }',
	'emerg access_log "a.log" already defined with conflicting parameters',
);

my @logs = (
	'listen quic with http2, the warning before the refusal'
		=> 'server { listen 127.0.0.1:8080 quic http2; }',
	'warn the "listen ... http2" directive is deprecated, use the "http2" directive instead'
		. "\n" . 'emerg "listen" directive "http2" parameter is incompatible with "quic"',
	'a warning on a line before a refusal'
		=> "server { listen 127.0.0.1:8080 http2; }\nserver { listen 127.0.0.1:8081 quic ssl; }",
	'warn the "listen ... http2" directive is deprecated, use the "http2" directive instead'
		. "\n" . 'emerg "listen" directive "ssl" parameter is incompatible with "quic"',
	'no warning from a line after a refusal'
		=> "server { listen 127.0.0.1:8081 quic ssl; }\nserver { listen 127.0.0.1:8080 http2; }",
	'emerg "listen" directive "ssl" parameter is incompatible with "quic"',
	'set variables that overflow one variables_hash bucket'
		=> 'variables_hash_bucket_size 256; variables_hash_max_size 1; server { '
		. join(' ', map { sprintf('set $v%03d', $_) . ('v' x 196) . ' 1;' } 1 .. 300) . ' }',
	'warn could not build optimal variables_hash, you should increase either variables_hash_max_size: 1 or variables_hash_bucket_size: 256; ignoring variables_hash_bucket_size'
		. "\n" . 'emerg could not build variables_hash, you should increase variables_hash_max_size: 1',
);

$t->plan(@http / 3 + @server / 3 + @texts / 3 + @logs / 3 + 4);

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

my $port = 8100;

while (my ($name, $conf, $text) = splice @http, 0, 3) {
	is(start($t, $port++, $conf =~ /^\{(.*)\}$/ ? $1 : "events { } http { %%TEST_GLOBALS_HTTP%% $conf"
		. ' server { listen 127.0.0.1:8080; } }'), $text, $name);
}

while (my ($name, $conf, $text) = splice @server, 0, 3) {
	is(start($t, $port++, 'events { } http { %%TEST_GLOBALS_HTTP%%'
		. " server { listen 127.0.0.1:8080; $conf } }"), $text, $name);
}

while (my ($name, $conf, $text) = splice @texts, 0, 3) {
	is(said($t, $conf =~ /^\{(.*)\}$/ ? $1 : "events { } http { %%TEST_GLOBALS_HTTP%% $conf }"),
		$text, $name);
}

while (my ($name, $conf, $text) = splice @logs, 0, 3) {
	is(said_all($t, "events { } http { %%TEST_GLOBALS_HTTP%% $conf }"), $text, $name);
}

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

    # TLS 1.0 and 1.1 listed: the OpenSSL of the reference nginx still refuses
    # them at its default security level, so twinx, which has neither, makes
    # the same handshakes (#1017)
    server {
        listen       127.0.0.1:8081 ssl;
        server_name  localhost;

        ssl_certificate      cert.pem;
        ssl_certificate_key  cert.key;
        ssl_protocols        TLSv1 TLSv1.1 TLSv1.2;

        return 200 "SEE-THIS";
    }
}

END

$t->run();

like(http_get('/a'), qr/SEE-THIS$/, 'accepted');

my $old = handshake('-tls1_1');
like($old, qr/New, \(NONE\), Cipher is \(NONE\)/,
	'ssl_protocols TLSv1.1, refused');
like($old, qr/alert protocol version/, 'ssl_protocols TLSv1.1, alert');
like(handshake('-tls1_2'), qr/New, TLSv1\.2, Cipher is (?!\(NONE\))/,
	'ssl_protocols TLSv1.2, accepted');

sub handshake {
	my ($version) = @_;

	return `openssl s_client -connect 127.0.0.1:8081 $version -cipher DEFAULT:\@SECLEVEL=0 -servername localhost </dev/null 2>&1`;
}

sub said {
	my ($err, $status) = checked(@_);
	my @lines = messages($err);
	return $err unless @lines;
	return $lines[0] if $status eq '0' || $lines[0] =~ /^emerg /;
	return join "\n", @lines, "status $status" unless grep { /^emerg / } @lines;
	return join "\n", @lines;
}

sub said_all {
	my ($err) = checked(@_);
	return join("\n", messages($err)) || $err;
}

sub messages {
	my ($err) = @_;
	my @lines = $err =~ /\[(emerg|warn)\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/mg;
	return map { "$lines[2 * $_] $lines[2 * $_ + 1]" } 0 .. @lines / 2 - 1;
}

sub checked {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf', '-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	my $status = 'none after 5 s';

	for (1 .. 500) {
		if (waitpid($pid, WNOHANG) != 0) {
			$status = $?;
			last;
		}
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	return ($t->read_file('test.err'), $status);
}

sub refusal {
	my ($t, $port) = @_;
	my $d = $t->testdir();
	my $err = $t->read_file('start.err');
	my @lines = $err =~ /\[emerg\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/mg;

	s/\Q$d\E/%%TESTDIR%%/g, s/127\.0\.0\.1:$port\b/127.0.0.1:8080/g for @lines;
	return @lines ? join "\n", @lines : "no [emerg]: $err";
}

sub start {
	my ($t, $port, $conf) = @_;
	my $d = $t->testdir();

	$conf =~ s/127\.0\.0\.1:8080/127.0.0.1:$port/g;
	$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', "$d/start.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		return refusal($t, $port) if waitpid($pid, WNOHANG) != 0;
		last if -s "$d/nginx.pid";
		select undef, undef, undef, 0.01;
	}

	my $started = -s "$d/nginx.pid";

	for (1 .. 500) {
		kill 'TERM', $pid;
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";
	return $started ? 'accepted' : 'no pid file: ' . $t->read_file('start.err');
}
