#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: options twinx accepts but
# does not carry out (no-ops). Each row of the tables below is one such option:
# a location, or for a listen parameter a server of its own, that sets it, and
# requests to it. The same file runs on nginx and on twinx, and each response
# must be what nginx gives (status, the headers compared, body). Passing on
# nginx shows the expected values are right; passing on twinx shows the option
# changes nothing a client sees.
# docs/directives.md lists these no-ops with their reasons.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ CRLF /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache http_ssl socket_ssl/)
	->has_daemon('openssl');

# each row: the option, the location's own directives, and the files it is
# requested for; the location is /<n>/ for the row's index n, and every file
# is in each location's directory

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

my @rows = (
	'access_log buffer= flush=',
		'access_log %%TESTDIR%%/buffered.log combined buffer=64k flush=1h;',
		[qw/ small.html large.html /],
	'postpone_output',
		'postpone_output 64k;',
		[qw/ small.html large.html /],
	'output_buffers',
		'sendfile off; output_buffers 1 1k;',
		[qw/ small.html large.html /],
	# each file twice: a MISS, then a HIT from the cache
	'proxy_cache_path use_temp_path=off',
		'proxy_pass http://127.0.0.1:8081; proxy_cache OFF;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
	'proxy_cache_path use_temp_path=on',
		'proxy_pass http://127.0.0.1:8081; proxy_cache ON;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
	'proxy_cache_path loader_*, manager_*',
		'proxy_pass http://127.0.0.1:8081; proxy_cache PACE;'
		. ' proxy_cache_valid 200 1m; add_header X-Cache $upstream_cache_status;',
		[qw/ small.html small.html large.html large.html /],
	# the backend answers /<n>/echo with the X-Body header, which is the
	# $request_body of the POST requests below
	'client_body_in_single_buffer',
		'client_body_in_single_buffer on; client_body_buffer_size 1k;'
		. ' proxy_set_header X-Body $request_body;'
		. ' proxy_pass http://127.0.0.1:8081;',
		[qw/ small.html large.html /],
	# the hash sizes are set in http, connection_pool_size in the server
	# with the names requested below
	'server_names_hash_*, connection_pool_size',
		'',
		[qw/ small.html large.html /],
);

# listen parameters, each in a server on a port of its own: the option, the
# parameters and the port; the row's files are requested from that server

my @listens = (
	'listen reuseport', 'reuseport', 8082,
	'listen deferred', 'deferred', 8083,
	'listen so_keepalive=', 'so_keepalive=30m::10', 8084,
	'listen rcvbuf= sndbuf=', 'rcvbuf=8k sndbuf=8k', 8085,
	'listen fastopen=', 'fastopen=10', 8086,
	'listen multipath', 'multipath', 8087,
	'listen bind', 'bind', 8088,
);

# TLS options, each in a server on a port of its own: the option, the
# server's directives and the port; the row's files are requested from that
# server over TLS 1.2 and over TLS 1.3

my @tls = (
	'ssl_conf_command Options KTLS',
		'ssl_conf_command Options KTLS; sendfile on;', 8443,
	'ssl_session_cache builtin:',
		'ssl_session_cache builtin:1000; ssl_session_tickets off;', 8444,
	'ssl_protocols SSLv2 SSLv3 TLSv1 TLSv1.1',
		'ssl_protocols SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;', 8445,
);

my ($locations, $servers, @cases, %index, %tls) = ('', '');
for (my $n = 0; $n < @rows / 3; $n++) {
	my ($name, $conf, $uris) = @rows[3 * $n .. 3 * $n + 2];
	$index{$name} = $n;
	$locations .= "        location /$n/ { $conf }\n";
	push @cases, [ $name, 8080, map { "/$n/$_" } @$uris ];
}
for (my $i = 0; $i < @listens / 3; $i++) {
	my ($name, $params, $port) = @listens[3 * $i .. 3 * $i + 2];
	my $n = @cases;
	$index{$name} = $n;
	$servers .= "    server { listen 127.0.0.1:$port $params; root %%TESTDIR%%; }\n";
	push @cases, [ $name, $port, map { "/$n/$_" } qw/ small.html large.html / ];
}

for (my $i = 0; $i < @tls / 3; $i++) {
	my ($name, $conf, $port) = @tls[3 * $i .. 3 * $i + 2];
	my $n = @cases;
	($index{$name}, $tls{$name}) = ($n, 1);
	$servers .= "    server { listen 127.0.0.1:$port ssl; root %%TESTDIR%%; $conf }\n";
	push @cases, [ $name, $port, map { "/$n/$_" } qw/ small.html large.html / ];
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache_off keys_zone=OFF:1m use_temp_path=off;
    proxy_cache_path %%TESTDIR%%/cache_on keys_zone=ON:1m use_temp_path=on;
    proxy_cache_path %%TESTDIR%%/cache_pace keys_zone=PACE:1m
                     loader_files=10 loader_sleep=10ms loader_threshold=20ms
                     manager_files=10 manager_sleep=10ms manager_threshold=20ms;

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server_names_hash_bucket_size 128;
    server_names_hash_max_size 1024;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }

    server {
        listen       127.0.0.1:8080;
        server_name  names.example www.names.example *.wild.names.example
                     a-rather-long-server-name-for-the-hash.names.example;

        connection_pool_size 512;

        root %%TESTDIR%%;
        add_header X-Server names;
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        root %%TESTDIR%%;

        location ~ /echo\$ {
            return 200 "\$http_x_body";
        }
    }

$servers}

END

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

for my $n (0 .. $#cases) {
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}

# per request: status, Content-Type, Content-Length, ETag and body
my $requests = 0;
$requests += (@$_ - 2) * ($tls{$_->[0]} ? 2 : 1) for @cases;
$t->plan(5 * $requests + 1 + 3 + 4 + 4 + 2 + 1);

$t->run();

###############################################################################

my (%passed, $total);

for my $case (@cases) {
	my ($name, $port, @uris) = @$case;
	my $ok = 1;
	for my $uri (@uris) {
	for my $version ($tls{$name} ? qw/ TLSv1_2 TLSv1_3 / : '') {
		my ($file) = $uri =~ m!([^/]+)$!;
		my $r = $version ? https_get($uri, $port, SSL_version => $version)
			: http_get($uri, PeerAddr => '127.0.0.1:' . port($port));
		my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		my $what = join ', ', $name, $uri, $version || ();
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$what, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$what, Content-Type");
		$ok &= like($head, qr/\x0d\x0aContent-Length: \Q${\ length $files{$file}}\E\x0d\x0a/,
			"$what, Content-Length");
		$ok &= like($head, qr/\x0d\x0aETag: "[0-9a-f]+-[0-9a-f]+"\x0d\x0a/,
			"$what, ETag");
		$ok &= is($body, $files{$file}, "$what, body");
	}
	}
	$passed{$name} = $ok;
}

# a third request for a cached file is answered from the cache

for my $name ('proxy_cache_path use_temp_path=off', 'proxy_cache_path use_temp_path=on',
	'proxy_cache_path loader_*, manager_*')
{
	my $uri = "/$index{$name}/small.html";
	$passed{$name} &= like(http_get($uri),
		qr/\x0d\x0aX-Cache: HIT\x0d\x0a(.*\x0d\x0a)?\x0d\x0asmall\z/s, "$name, $uri, HIT");
}

# POST bodies smaller and larger than client_body_buffer_size; nginx keeps the
# larger one in a file, and $request_body is then empty

{
	my $name = 'client_body_in_single_buffer';
	my $uri = "/$index{$name}/echo";
	for my $body ('x' x 100, 'y' x 3000) {
		my $size = length $body;
		my $r = http("POST $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
			. "Content-Length: $size\x0d\x0a\x0d\x0a$body");
		my ($head, $got) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head //= '';
		$passed{$name} &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/,
			"$name, $size bytes, status");
		$passed{$name} &= is($got, $size < 1024 ? $body : '', "$name, $size bytes, body");
	}
}

# the server is found by each of its names

{
	my $name = 'server_names_hash_*, connection_pool_size';
	my $uri = "/$index{$name}/small.html";
	for my $host (qw/ names.example www.names.example x.wild.names.example
		a-rather-long-server-name-for-the-hash.names.example /)
	{
		my $r = http("GET $uri HTTP/1.0\x0d\x0aHost: $host\x0d\x0a\x0d\x0a");
		$passed{$name} &= like($r,
			qr/^HTTP\/1\.1 200 OK\x0d\x0a.*\x0d\x0aX-Server: names\x0d\x0a(.*\x0d\x0a)?\x0d\x0asmall\z/s,
			"$name, $host");
	}
}

# a TLS 1.2 session is resumed from the builtin cache, without tickets

{
	my $name = 'ssl_session_cache builtin:';
	my $uri = "/$index{$name}/small.html";
	my ($reused, $ses) = resume(8444, $uri);
	$passed{$name} &= is($reused, 0, "$name, new session");
	($reused) = resume(8444, $uri, $ses);
	$passed{$name} &= is($reused, 1, "$name, session resumed");
}

# TLS 1.0, even from a client that allows it, gets no answer: OpenSSL's
# security level keeps it off in nginx, and twinx has no TLS 1.0

{
	my $name = 'ssl_protocols SSLv2 SSLv3 TLSv1 TLSv1.1';
	my $s = IO::Socket::SSL->new(PeerAddr => '127.0.0.1:' . port(8445),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => 'TLSv1', SSL_cipher_list => 'DEFAULT:@SECLEVEL=0');
	my $r = $s ? http_get("/$index{$name}/small.html", socket => $s) : '';
	$passed{$name} &= is($r, '', "$name, TLSv1");
}

# buffer= and flush= change only when the lines are written: each request's
# line is in the log once the server has stopped

$t->stop();

my $log = $t->read_file('buffered.log');
my $name = $cases[0][0];
my $lines = grep { $log =~ /"GET \Q$_\E HTTP\/1\.0" 200 / } @{$cases[0]}[2 .. $#{$cases[0]}];
$passed{$name} &= is($lines, @{$cases[0]} - 2, "$name, lines logged");

$total = @cases;
diag("no-op: " . (grep { $_ } values %passed) . " of $total");

###############################################################################

sub https_get {
	my ($uri, $port, %extra) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		%extra,
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http_get($uri, socket => $s);
}

# a TLS 1.2 request with the session given: whether the session was resumed
# and the response came, and the session to resume next

sub resume {
	my ($port, $uri, $ses) = @_;
	my ($reused, $reply, $new) = (0, '');

	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(8);
		my $s = IO::Socket::INET->new('127.0.0.1:' . port($port))
			or die "Can't connect: $!\n";
		my $ctx = Net::SSLeay::CTX_new() or die "Can't create SSL context\n";
		Net::SSLeay::CTX_set_min_proto_version($ctx, 0x0303);
		Net::SSLeay::CTX_set_max_proto_version($ctx, 0x0303);
		my $ssl = Net::SSLeay::new($ctx) or die "Can't create SSL connection\n";
		Net::SSLeay::set_session($ssl, $ses) if defined $ses;
		Net::SSLeay::set_fd($ssl, fileno($s));
		Net::SSLeay::connect($ssl) == 1 or die "Can't connect with SSL\n";
		Net::SSLeay::write($ssl, "GET $uri HTTP/1.0" . CRLF . CRLF);
		while (defined(my $got = Net::SSLeay::read($ssl))) {
			last unless length $got;
			$reply .= $got;
		}
		$reused = Net::SSLeay::session_reused($ssl) ? 1 : 0;
		$new = Net::SSLeay::get1_session($ssl);
		alarm(0);
	};
	alarm(0);

	return (($reply =~ /small\z/ ? $reused : -1), $new);
}

###############################################################################
