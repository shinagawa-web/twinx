#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the tuning directives of
# #652 (task 2.2 of #651), common in real configurations, each carried out or
# accepted as a no-op. Each row of the table below is one directive: what it
# sets, in main, events, http or a location of its own, and requests to that
# location. The same file runs on nginx and on twinx, and each response must be
# what nginx gives (status, the headers compared, body; a gzipped body after
# decoding, since zlib's bytes may differ). Passing on nginx shows the
# expected values are right; passing on twinx shows twinx answers the same.
# docs/directives.md lists the no-ops with their reasons.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT :gzip http_content /;
use Socket qw/ CRLF /;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Uncompress::Gunzip; };
plan(skip_all => "IO::Uncompress::Gunzip not found") if $@;

my $t = Test::Nginx->new()->has(qw/http gzip http_ssl socket_ssl rewrite/)
	->has_daemon('openssl');

my %files = (
	'small.html' => 'small',
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
);

# each row: the directive, where it is set (main, events, http, location or
# tls), what is set there, and whether its location gzips; the location is
# /<n>/ for the row's index n, and every file is in each location's directory
# and requested from it with and without Accept-Encoding: gzip; a tls row is
# set in a TLS server of its own, on port 8443 + n, and is requested over TLS
# 1.2 and over TLS 1.3; #652 lists 30 directives, and "tuning: N of N" below
# counts the rows done so far
#
# to add a row, add it here; a directive of main, events or http goes in the
# block of that name, so the rows of one block must agree with each other

my @rows = (
	'multi_accept', 'events', 'multi_accept on;', 0,
	'use', 'events', 'use epoll;', 0,
	'accept_mutex', 'events', 'accept_mutex on;', 0,
	'worker_cpu_affinity', 'main', 'worker_cpu_affinity auto;', 0,
	'gzip_comp_level', 'location', 'gzip_comp_level 9;', 1,
	'gzip_buffers', 'location', 'gzip_buffers 16 8k;', 1,
	'reset_timedout_connection', 'location', 'reset_timedout_connection on;', 0,
	'aio', 'location', 'aio threads;', 0,
	'aio_write', 'location', 'aio_write on;', 0,
	'ssl_buffer_size', 'tls', 'ssl_buffer_size 4k;', 0,
	'ssl_dhparam', 'tls', 'ssl_dhparam dhparam.pem;', 0,
	'ssl_early_data', 'tls',
		'ssl_early_data on; add_header X-Early "[$ssl_early_data]";', 0,
	'open_file_cache', 'location', 'open_file_cache max=10 inactive=60s;', 0,
	'open_file_cache_valid', 'location',
		'open_file_cache max=10; open_file_cache_valid 60s;', 0,
	'open_file_cache_min_uses', 'location',
		'open_file_cache max=10; open_file_cache_min_uses 3;', 0,
	'open_file_cache_errors', 'location',
		'open_file_cache max=10; open_file_cache_errors on;', 0,
	'uninitialized_variable_warn', 'location', 'uninitialized_variable_warn off;', 0,
	'http2_max_requests', 'http', 'http2_max_requests 1;', 0,
	'http2_max_field_size', 'http', 'http2_max_field_size 64;', 0,
	'http2_max_header_size', 'http', 'http2_max_header_size 64;', 0,
	'types_hash_max_size', 'http', 'types_hash_max_size 2048;', 0,
	'proxy_headers_hash_max_size', 'location', 'proxy_headers_hash_max_size 1024;', 0,
	'proxy_headers_hash_bucket_size', 'location', 'proxy_headers_hash_bucket_size 128;', 0,
	'variables_hash_max_size', 'http', 'variables_hash_max_size 2048;', 0,
	'variables_hash_bucket_size', 'http', 'variables_hash_bucket_size 128;', 0,
	'map_hash_bucket_size', 'http',
		'map_hash_bucket_size 128; map $uri $tuning { /a 1; }', 0,
);

# directives that change the answer by the request: each case is a location
# /a<n>/ of its own with what is set there, the request's headers, besides
# Accept-Encoding: gzip, and whether nginx answers large.html gzipped and with
# an ETag

my $msie6 = 'User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)';
my $msie6_sv1 = 'User-Agent: Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)';

my @answers = (
	[ 'gzip_proxied', 'gzip on;', '', 1, 1 ],
	[ 'gzip_proxied', 'gzip on;', 'Via: 1.1 p', 0, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied any;', 'Via: 1.1 p', 1, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied off;', 'Via: 1.1 p', 0, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied auth;',
		"Via: 1.1 p\x0d\x0aAuthorization: Basic eDp5", 1, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied no_etag;', 'Via: 1.1 p', 0, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied no_etag; etag off;',
		'Via: 1.1 p', 1, 0 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied no_last_modified;',
		'Via: 1.1 p', 1, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied expired; expires -1h;',
		'Via: 1.1 p', 1, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied expired; expires 1h;',
		'Via: 1.1 p', 0, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied any; expires 1h;',
		'Via: 1.1 p', 1, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied no-cache private;'
		. ' add_header Cache-Control "private, max-age=0";', 'Via: 1.1 p', 1, 1 ],
	[ 'gzip_proxied', 'gzip on; gzip_proxied no-store;'
		. ' add_header Cache-Control public;', 'Via: 1.1 p', 0, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable msie6;', $msie6, 0, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable msie6;', $msie6_sv1, 1, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable msie6;', 'User-Agent: curl/8', 1, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable "^curl/" bot;', 'User-Agent: CURL/8', 0, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable "^curl/" bot;', 'User-Agent: GoodBot', 0, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable "^curl/" bot;', 'User-Agent: Mozilla', 1, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable "^curl/" bot;', '', 1, 1 ],
	[ 'gzip_disable', 'gzip on; gzip_disable "^curl/"; gzip_proxied any;',
		"Via: 1.1 p\x0d\x0aUser-Agent: curl/8", 0, 1 ],
	[ 'etag', 'etag off;', '', 0, 0 ],
	[ 'etag', 'etag on;', '', 0, 1 ],
	[ 'etag', 'etag off; gzip on;', '', 1, 0 ],
);

my %block = (main => '', events => '', http => '');
my ($locations, $servers, @cases) = ('', '');
for (my $n = 0; $n < @rows / 4; $n++) {
	my ($name, $where, $conf, $gzip) = @rows[4 * $n .. 4 * $n + 3];
	my $own = $where eq 'location' ? "$conf " : '';
	$block{$where} .= "    $conf\n" unless $where eq 'location' || $where eq 'tls';
	$own .= 'gzip on; gzip_vary on;' if $gzip;
	if ($where eq 'tls') {
		my $port = 8443 + $n;
		$servers .= "    server { listen 127.0.0.1:$port ssl; root %%TESTDIR%%; $conf"
			. " location /$n/ { $own } }\n";
	} else {
		$locations .= "        location /$n/ { $own }\n";
	}
	push @cases, [ $name, $n, $gzip, $where eq 'tls' ];
}
for my $n (0 .. $#answers) {
	$locations .= "        location /a$n/ { $answers[$n][1] }\n";
}

# open_file_cache with files changed on disk: /ofc/ keeps what it opened for
# 60s, /ofs/ for 1s
$locations .= "        location /ofc/ { open_file_cache max=10 inactive=60s;"
	. " open_file_cache_valid 60s; open_file_cache_min_uses 1;"
	. " open_file_cache_errors on; }\n"
	. "        location /ofs/ { open_file_cache max=10;"
	. " open_file_cache_valid 1s; open_file_cache_errors on; }\n"
	. "        location /oft/ { open_file_cache max=10 inactive=60s;"
	. " open_file_cache_valid 60s; open_file_cache_errors on;"
	. " try_files \$uri /oft/fallback.html; }\n"
	. "        location /ofi/ { open_file_cache max=10 inactive=60s;"
	. " open_file_cache_valid 60s; }\n";
my @changes = qw/ append rename delete create /;

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

$block{main}
events {
$block{events}}

http {
    %%TEST_GLOBALS_HTTP%%

$block{http}
    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }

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

# DH parameters, used by nginx only for DHE suites, which these clients do
# not offer when ECDHE is there
system("openssl dhparam -dsaparam -out $d/dhparam.pem 2048 >>$d/openssl.out 2>&1") == 0
	or die "Can't create DH parameters: $!\n";

for my $case (@cases) {
	my $n = $case->[1];
	mkdir "$d/$n";
	$t->write_file("$n/$_", $files{$_}) for keys %files;
}
for my $n (0 .. $#answers) {
	mkdir "$d/a$n";
	$t->write_file("a$n/large.html", $files{'large.html'});
}
for my $dir (qw/ ofc ofs /) {
	mkdir "$d/$dir";
	$t->write_file("$dir/$_.html", "old $_") for qw/ append rename delete /;
}
mkdir "$d/oft";
$t->write_file("oft/$_.html", $_) for qw/ fallback delete /;
mkdir "$d/ofi";
mkdir "$d/ofi/dir";
$t->write_file('ofi/dir/index.html', 'index');

# per file, and per TLS version for a tls row: plain (status, Content-Type,
# Content-Length, ETag, body) and with Accept-Encoding: gzip (status,
# Content-Type, Content-Encoding, Vary, body); per answer case: status,
# Content-Encoding, ETag, body; for open_file_cache, each of @changes: the
# first answer in both locations, the answer within valid and the answer
# after it; the try_files and index cases, first and within valid; and for
# ssl_early_data, a TLS 1.3 session resumed with 0-RTT: early data accepted,
# status, $ssl_early_data, body
$t->plan(keys(%files) * 10 * (map { $_->[3] ? (1, 1) : 1 } @cases)
	+ 4 * @answers + 4 * @changes + 6 + 4);

$t->run();

###############################################################################

my %passed;

for my $case (@cases) {
	my ($name, $n, $gzip, $tls) = @$case;
	my $ok = 1;
	for my $file (sort keys %files) {
	for my $version ($tls ? qw/ TLSv1_2 TLSv1_3 / : '') {
		my $uri = "/$n/$file";
		my $size = length $files{$file};
		my $what = join ', ', $name, $uri, $version || ();

		my ($head, $body) = split /\x0d\x0a\x0d\x0a/,
			$tls ? get($uri, 8443 + $n, $version) : http_get($uri), 2;
		$head = ($head // '') . "\x0d\x0a";
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$what, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$what, Content-Type");
		$ok &= like($head, qr/\x0d\x0aContent-Length: $size\x0d\x0a/,
			"$what, Content-Length");
		$ok &= like($head, qr/\x0d\x0aETag: "[0-9a-f]+-[0-9a-f]+"\x0d\x0a/,
			"$what, ETag");
		$ok &= is($body, $files{$file}, "$what, body");

		my $r = ($tls ? get($uri, 8443 + $n, $version, 'Accept-Encoding: gzip')
			: http_gzip_request($uri)) // '';
		($head) = split /\x0d\x0a\x0d\x0a/, $r, 2;
		$head = ($head // '') . "\x0d\x0a";
		$body = http_content($r);
		$ok &= like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$what, gzip, status");
		$ok &= like($head, qr/\x0d\x0aContent-Type: text\/html\x0d\x0a/,
			"$what, gzip, Content-Type");
		# gzip_min_length is 20 by default
		if ($gzip && $size >= 20) {
			$ok &= like($head, qr/\x0d\x0aContent-Encoding: gzip\x0d\x0a/,
				"$what, gzip, Content-Encoding");
			$ok &= like($head, qr/\x0d\x0aVary: Accept-Encoding\x0d\x0a/,
				"$what, gzip, Vary");
			my $plain;
			IO::Uncompress::Gunzip::gunzip(\$body => \$plain);
			$body = $plain;
		} else {
			$ok &= unlike($head, qr/\x0d\x0aContent-Encoding:/i,
				"$what, gzip, no Content-Encoding");
			$ok &= unlike($head, qr/\x0d\x0aVary:/i, "$what, gzip, no Vary");
		}
		$ok &= is($body, $files{$file}, "$what, gzip, body");
	}
	}
	$passed{$name} = $ok;
}

# ssl_early_data: the request sent as early data on a resumed TLS 1.3 session

{
	my ($n) = map { $_->[1] } grep { $_->[0] eq 'ssl_early_data' } @cases;
	my $port = port(8443 + $n);
	$t->write_file('early.txt', "GET /$n/small.html HTTP/1.1" . CRLF
		. 'Host: localhost' . CRLF . 'Connection: close' . CRLF . CRLF);
	my $client = "openssl s_client -connect 127.0.0.1:$port -tls1_3 -ign_eof";
	`$client -sess_out $d/early.sess < $d/early.txt 2>&1`;
	my $r = `$client -sess_in $d/early.sess -early_data $d/early.txt < /dev/null 2>&1`;
	my $ok = like($r, qr/Early data was accepted/, 'ssl_early_data, accepted');
	$ok &= like($r, qr/^HTTP\/1\.1 200 OK\x0d$/m, 'ssl_early_data, status');
	$ok &= like($r, qr/^X-Early: \[1\]\x0d$/m, 'ssl_early_data, variable');
	$ok &= like($r, qr/\x0d\x0a\x0d\x0asmall/, 'ssl_early_data, body');
	$passed{ssl_early_data} &&= $ok;
}

my @names = map { $_->[0] } @cases;

for my $n (0 .. $#answers) {
	my ($name, $conf, $header, $gzip, $etag) = @{$answers[$n]};
	push @names, $name unless exists $passed{$name};
	$passed{$name} //= 1;
	my $what = "$name, $conf, " . ($header =~ s/\x0d\x0a/, /gr || 'no header');
	my $r = http("GET /a$n/large.html HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF . 'Accept-Encoding: gzip' . CRLF
		. ($header ? $header . CRLF : '') . CRLF) // '';
	my ($head) = split /\x0d\x0a\x0d\x0a/, $r, 2;
	$head = ($head // '') . "\x0d\x0a";
	my $body = http_content($r);
	my $ok = like($head, qr/^HTTP\/1\.1 200 OK\x0d\x0a/, "$what, status");
	if ($gzip) {
		$ok &= like($head, qr/\x0d\x0aContent-Encoding: gzip\x0d\x0a/,
			"$what, gzip");
		my $plain;
		IO::Uncompress::Gunzip::gunzip(\$body => \$plain);
		$body = $plain;
	} else {
		$ok &= unlike($head, qr/\x0d\x0aContent-Encoding:/i, "$what, not gzip");
	}
	$ok &= $etag ? like($head, qr/\x0d\x0aETag: /, "$what, ETag")
		: unlike($head, qr/\x0d\x0aETag:/i, "$what, no ETag");
	$ok &= is($body, $files{'large.html'}, "$what, body");
	$passed{$name} &&= $ok;
}

# a file served once, then appended to, replaced by a rename, deleted, or
# created where it was missing: within open_file_cache_valid nginx answers as
# it did (the same length, Last-Modified and ETag, and the old body from the
# descriptor it keeps; with open_file_cache_errors on, still 404), and after it
# as the file is now

my %first;
my $ofc = 1;
for my $dir (qw/ ofc ofs /) {
	for my $change (@changes) {
		my $r = $first{"$dir/$change"} = answer("/$dir/$change.html");
		my $old = "old $change";
		$ofc &= like($r, $change eq 'create' ? qr/^404 / :
			qr/^200 ${\ length $old} \S.* "[0-9a-f]+-[0-9a-f]+" \Q$old\E$/,
			"open_file_cache, /$dir/, $change, first");
	}
}

for my $dir (qw/ ofc ofs /) {
	open my $fh, '>>', "$d/$dir/append.html" or die "Can't append: $!\n";
	print $fh ' and more';
	close $fh;
	$t->write_file("$dir/new.html", 'new rename, longer');
	rename "$d/$dir/new.html", "$d/$dir/rename.html"
		or die "Can't rename: $!\n";
	unlink "$d/$dir/delete.html" or die "Can't delete: $!\n";
	$t->write_file("$dir/create.html", 'created');
}

for my $change (@changes) {
	$ofc &= is(answer("/ofc/$change.html"), $first{"ofc/$change"},
		"open_file_cache, $change, within valid");
}

# past the 1s of /ofs/
select undef, undef, undef, 2.1;

my %now = (append => 'old append and more', rename => 'new rename, longer',
	create => 'created');
for my $change (@changes) {
	my $body = $now{$change};
	$ofc &= like(answer("/ofs/$change.html"), defined $body
		? qr/^200 ${\ length $body} \S.* "[0-9a-f]+-[0-9a-f]+" \Q$body\E$/
		: qr/^404 /, "open_file_cache, $change, after valid");
}

# try_files and index look their files up through the cache too: within valid
# a file deleted since is still found and served, and with
# open_file_cache_errors on a file created since is still not found

my %looked = ('/oft/delete.html' => 'delete', '/oft/create.html' => 'fallback',
	'/ofi/dir/' => 'index');
my @looked = sort keys %looked;
for my $uri (@looked) {
	$ofc &= like(answer($uri), qr/^200 .* \Q$looked{$uri}\E$/,
		"open_file_cache, $uri, first");
}
unlink "$d/oft/delete.html" or die "Can't delete: $!\n";
$t->write_file('oft/create.html', 'created');
unlink "$d/ofi/dir/index.html" or die "Can't delete: $!\n";
for my $uri (@looked) {
	$ofc &= like(answer($uri), qr/^200 .* \Q$looked{$uri}\E$/,
		"open_file_cache, $uri, within valid");
}
$passed{open_file_cache} &&= $ofc;

diag("$_: " . ($passed{$_} ? 'done' : 'not done')) for @names;
diag("tuning: " . (grep { $_ } values %passed) . " of " . @names);

###############################################################################

# status, Content-Length, Last-Modified, ETag and body of a GET, joined by
# spaces

sub answer {
	my ($uri) = @_;
	my ($head, $body) = split /\x0d\x0a\x0d\x0a/, http_get($uri) // '', 2;
	$head //= '';
	my ($status) = $head =~ /^HTTP\/1\.1 (\d+)/;
	my @h = map { $head =~ /\x0d\x0a$_: ([^\x0d]*)/i ? $1 : '-' }
		qw/ Content-Length Last-Modified ETag /;
	return join ' ', $status // '-', @h, $body // '';
}

###############################################################################

# a request over TLS of the version given, with the header given

sub get {
	my ($uri, $port, $version, $header) = @_;
	my $s = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port($port),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_version => $version,
	) or return "connect failed: $IO::Socket::SSL::SSL_ERROR";
	return http("GET $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF . ($header ? $header . CRLF : '') . CRLF,
		socket => $s);
}

###############################################################################
