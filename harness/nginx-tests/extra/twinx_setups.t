#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: common docker-compose
# setups, end to end (#654). Each setup is a whole configuration in the shape
# the official nginx image uses: its nginx.conf, unchanged but for the paths
# the test needs, its mime.types as shipped, and one conf.d/*.conf server as
# docker-compose users write it. Each setup has a fixed list of requests, and
# every answer must be nginx's: the status, the headers in @compared (each
# present with the value expected, or absent) and the body. The same file
# runs on nginx and on twinx; passing on nginx shows the expected values are
# right. For each request, "twinx explain" on twinx, or nginx's answer on
# nginx, must also give what nginx did, per item where it applies: the server,
# the location, the URI the upstream got, the headers the location sets that
# it got, and the FastCGI params the responder got (see "explain_expected").
#
# To add a setup, push one more entry onto @setups: its name, its conf.d
# server (listening on 127.0.0.1:%%PORT_8080%%, and for TLS on
# 127.0.0.1:%%PORT_8443%% with %%TESTDIR%%/localhost.crt, the setup's files under
# %%TESTDIR%%/<name>/), its files, and a sub giving its requests. Each setup
# runs on its own, with a fresh start of the server.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use IO::Select;
use IO::Socket::INET;
use MIME::Base64 qw/encode_base64/;
use POSIX ();

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http rewrite proxy map fastcgi gzip auth_basic http_ssl http_v2/)
	->has_daemon('openssl');
my $d = $t->testdir();

# twinx explain runs on twinx only; on nginx the same items are read from
# nginx's answers, which shows the expected values are right
my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;

# the items of explain compared, each where it applies
my @items = qw/server location upstream_uri proxy_headers fastcgi_params/;

# the headers compared on every answer
my @compared = qw/Content-Type Content-Length Location Last-Modified ETag
	Accept-Ranges Connection Upgrade Sec-WebSocket-Accept Expires Cache-Control
	Content-Encoding Vary WWW-Authenticate/;

# the official image's index.html and 50x.html
my $welcome = <<'END';
<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
</head>
<body>
<h1>Welcome to nginx!</h1>
</body>
</html>
END
my $error = <<'END';
<!DOCTYPE html>
<html>
<head>
<title>Error</title>
</head>
<body>
<h1>An error occurred.</h1>
</body>
</html>
END

# each setup: its name, its conf.d server, its files under %%TESTDIR%%/<name>/,
# and a sub that gives its requests once the files are written. Each request:
# its method, URI, extra request headers, and what nginx answers: the status
# line, the value of each compared header (undef or left out for absent, or
# a sub that gives it from the answer's head, for a value that depends on
# the time), and the body ("page" gives the body nginx generates for a
# status, with the server's own name in it); and, if needed, how to send it
# and read it: { body => the request body }, { websocket => a message sent
# after the upgrade }, { gunzip => 1 } to compare the body unchunked and
# uncompressed, { tls => the TLS version } to send it over TLS to port 8443,
# or { h2 => 1 } to send it as HTTP/2 over TLS to port 8443. A
# setup with "daemon" set runs that daemon on port 8081: the recording
# upstream or the FastCGI responder; what it received is in its answers'
# bodies, so they compare it too.

# the single-page app's index.html and stylesheet, long enough for gzip
my $spa = <<'END';
<!DOCTYPE html>
<html>
<head><title>App</title><link rel="stylesheet" href="/assets/app.css"></head>
<body><div id="root"></div><script src="/assets/app.js"></script></body>
</html>
END
my $css = <<'END';
body { margin: 0; font-family: sans-serif; }
#root { display: flex; flex-direction: column; }
#root > div { padding: 1em; }
END

my @setups = (
	{
		name => 'static',
		conf => <<'END',
server {
    listen       127.0.0.1:%%PORT_8080%%;
    server_name  localhost;

    root   %%TESTDIR%%/static/html;
    index  index.html;

    location / {
        try_files $uri $uri/ =404;
    }

    error_page   500 502 503 504  /50x.html;
    location = /50x.html {
    }
}
END
		files => {
			'html/index.html' => $welcome,
			'html/50x.html' => $error,
			'html/docs/index.html' => "<p>docs</p>\n",
			'html/style.css' => "body { margin: 0; }\n",
		},
		requests => sub {
			my %index = file('static/html/index.html');
			my %docs = file('static/html/docs/index.html');
			return (
				['GET', '/', {}, '200 OK', { 'Content-Type' => 'text/html', %index },
					$welcome],
				['GET', '/index.html', {}, '200 OK',
					{ 'Content-Type' => 'text/html', %index }, $welcome],
				['GET', '/style.css', {}, '200 OK',
					{ 'Content-Type' => 'text/css',
						file('static/html/style.css') },
					"body { margin: 0; }\n"],
				['GET', '/50x.html', {}, '200 OK',
					{ 'Content-Type' => 'text/html',
						file('static/html/50x.html') }, $error],
				['GET', '/missing.html', {}, '404 Not Found',
					{ 'Content-Type' => 'text/html' }, page('404 Not Found')],
				['GET', '/docs/', {}, '200 OK',
					{ 'Content-Type' => 'text/html', %docs }, "<p>docs</p>\n"],
				['GET', '/docs', {}, '301 Moved Permanently',
					{ 'Content-Type' => 'text/html',
						'Location' => 'http://localhost:' . port(8080) . '/docs/' },
					page('301 Moved Permanently')],
				['HEAD', '/', {}, '200 OK',
					{ 'Content-Type' => 'text/html', %index }, ''],
				['GET', '/', { 'If-Modified-Since' => $index{'Last-Modified'} },
					'304 Not Modified',
					{ 'Last-Modified' => $index{'Last-Modified'},
						'ETag' => $index{'ETag'} }, ''],
			);
		},
	},
	# a reverse proxy to an app with a WebSocket upgrade, Connection set
	# as a literal, and again through a map of $http_upgrade
	proxy_setup('proxy', '', '"upgrade"', 'upgrade'),
	proxy_setup('proxy-map', <<'END', '$connection_upgrade', 'close'),
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

END
	# PHP-FPM: a front controller with try_files, the image's fastcgi_params,
	# SCRIPT_FILENAME and PATH_INFO from fastcgi_split_path_info; the
	# FastCGI responder on port 8081 stands for PHP-FPM
	{
		name => 'php',
		daemon => \&fpm_daemon,
		conf => <<'END',
server {
    listen       127.0.0.1:%%PORT_8080%%;
    root         %%TESTDIR%%/php/html;
    index        index.php index.html;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        try_files $uri =404;
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_pass 127.0.0.1:%%PORT_8081%%;
        fastcgi_index index.php;
        include %%TESTDIR%%/fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_param PATH_INFO $fastcgi_path_info;
    }
}
END
		files => {
			'html/index.php' => "<?php echo 'index';\n",
			'html/info.php' => "<?php phpinfo();\n",
			'html/style.css' => "body { margin: 0; }\n",
		},
		requests => sub {
			my $form = 'application/x-www-form-urlencoded';
			my $php = '~ \\.php$';
			return (
				# try_files passes these on to location ~ \.php$
				fpm('GET', '/', {}, { DOCUMENT_URI => '/index.php' }, undef, $php),
				fpm('GET', '/index.php?a=1', {}, { QUERY_STRING => 'a=1' }),
				# not a .php URI, so location / and its fallback, not the split
				fpm('GET', '/info.php/extra/path', {},
					{ DOCUMENT_URI => '/index.php' }, undef, $php),
				['GET', '/missing.php', {}, '404 Not Found',
					{ 'Content-Type' => 'text/html' }, page('404 Not Found')],
				fpm('GET', '/blog/post?x=1&y=2', {},
					{ DOCUMENT_URI => '/index.php', QUERY_STRING => 'x=1&y=2' },
					undef, $php),
				fpm('POST', '/contact', { 'Content-Type' => $form },
					{ DOCUMENT_URI => '/index.php', CONTENT_TYPE => $form,
						CONTENT_LENGTH => 16, HTTP_CONTENT_TYPE => $form,
						HTTP_CONTENT_LENGTH => 16 },
					'name=twinx&x=a+b', $php),
				fpm('POST', '/index.php', { 'Content-Type' => $form },
					{ CONTENT_TYPE => $form, CONTENT_LENGTH => 16,
						HTTP_CONTENT_TYPE => $form, HTTP_CONTENT_LENGTH => 16 },
					'name=twinx&x=a+b'),
				['GET', '/style.css', {}, '200 OK',
					{ 'Content-Type' => 'text/css', file('php/html/style.css') },
					"body { margin: 0; }\n"],
				);
		},
	},
	# a single-page app: static files with a fallback to index.html for the
	# app's own routes, long-lived caching of the assets, gzip, and the API
	# proxied under /api/, the URI's /api/ replaced by the upstream's /; the
	# recording upstream on port 8081 stands for the API
	{
		name => 'spa',
		daemon => \&app_daemon,
		conf => <<'END',
server {
    listen       127.0.0.1:%%PORT_8080%%;
    root         %%TESTDIR%%/spa/html;
    index        index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /api/ {
        proxy_pass http://127.0.0.1:%%PORT_8081%%/;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location ~* \.(js|css|png|svg|ico)$ {
        expires 1y;
        add_header Cache-Control "public, immutable";
        try_files $uri =404;
    }

    gzip on;
    gzip_types text/css application/javascript application/json;
}
END
		files => {
			'html/index.html' => $spa,
			'html/assets/app.js' => "document.body.textContent = 'app';\n",
			'html/assets/app.css' => $css,
		},
		requests => sub {
			my %index = file('spa/html/index.html');
			my %css = file('spa/html/assets/app.css');
			my %cached = ('Expires' => sub { date_after($_[0], 31536000) },
				'Cache-Control' => 'max-age=31536000, public, immutable');
			my $set = "Host: localhost\x0d\x0aX-Forwarded-For: 127.0.0.1\x0d\x0a";
			return (
				['GET', '/', {}, '200 OK', { 'Content-Type' => 'text/html', %index },
					$spa],
				['GET', '/index.html', {}, '200 OK',
					{ 'Content-Type' => 'text/html', %index }, $spa],
				# an app route: the fallback
				['GET', '/users/42', {}, '200 OK',
					{ 'Content-Type' => 'text/html', %index }, $spa],
				['GET', '/assets/app.js', {}, '200 OK',
					{ 'Content-Type' => 'application/javascript',
						file('spa/html/assets/app.js'), %cached },
					"document.body.textContent = 'app';\n"],
				['GET', '/assets/x.js', {}, '404 Not Found',
					{ 'Content-Type' => 'text/html' }, page('404 Not Found')],
				app('GET', '/api/users?x=1', {}, "GET /users?x=1 HTTP/1.1\x0d\x0a"
					. "$set\x0d\x0a"),
				app('POST', '/api/items', { 'Content-Type' => 'application/json' },
					"POST /items HTTP/1.1\x0d\x0a$set"
					. "Content-Length: 7\x0d\x0a"
					. "Content-Type: application/json\x0d\x0a\x0d\x0a"
					. '{"a":1}', '{"a":1}'),
				['GET', '/assets/app.css', {}, '200 OK',
					{ 'Content-Type' => 'text/css', %css, %cached }, $css],
				# compressed: no length, a weak ETag, no ranges
				['GET', '/assets/app.css', { 'Accept-Encoding' => 'gzip' }, '200 OK',
					{ 'Content-Type' => 'text/css',
						'Last-Modified' => $css{'Last-Modified'},
						'ETag' => "W/$css{'ETag'}", 'Content-Encoding' => 'gzip',
						%cached }, $css, { gunzip => 1 }],
			);
		},
	},
	# basic auth on an admin path in front of an app, the users' passwords
	# in each scheme htpasswd writes: SHA-1, Apache MD5 and crypt; the
	# recording upstream on port 8081 stands for the app
	{
		name => 'auth',
		daemon => \&app_daemon,
		conf => <<'END',
upstream app {
    server 127.0.0.1:%%PORT_8081%%;
}

server {
    listen       127.0.0.1:%%PORT_8080%%;
    server_name  localhost;
    root         %%TESTDIR%%/auth/html;

    location / {
        try_files $uri $uri/ =404;
    }

    location /admin/ {
        auth_basic           "Restricted";
        auth_basic_user_file %%TESTDIR%%/auth/.htpasswd;
        proxy_pass http://app/;
    }
}
END
		files => {
			'html/index.html' => $welcome,
			# htpasswd -s, -m and -d; each password is "secret"
			'.htpasswd' => "sha:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n"
				. "apr:\$apr1\$Twinx123\$IsWD.Gn8Hot00ztZBMWJp1\n"
				. "des:twLE2xEVaX.vw\n",
		},
		requests => sub {
			my %index = file('auth/html/index.html');
			my $denied = ['401 Unauthorized',
				{ 'Content-Type' => 'text/html',
					'WWW-Authenticate' => 'Basic realm="Restricted"' },
				page('401 Authorization Required')];
			my $basic = sub { 'Basic ' . encode_base64($_[0], '') };
			my $as = sub {
				my ($user) = @_;
				my $auth = $basic->("$user:secret");
				return app('GET', '/admin/users?x=1', { Authorization => $auth },
					"GET /users?x=1 HTTP/1.1\x0d\x0aHost: app\x0d\x0a"
					. "Authorization: $auth\x0d\x0a\x0d\x0a");
			};
			return (
				['GET', '/', {}, '200 OK', { 'Content-Type' => 'text/html', %index },
					$welcome],
				['GET', '/admin/', {}, @$denied],
				['GET', '/admin/', { Authorization => $basic->('sha:wrong') },
					@$denied],
				['GET', '/admin/', { Authorization => $basic->('nobody:secret') },
					@$denied],
				$as->('sha'),
				$as->('apr'),
				$as->('des'),
			);
		},
	},
	# TLS with HTTP/2 in front of an app, and a redirect from plain HTTP; the
	# recording upstream on port 8081 stands for the app
	{
		name => 'tls',
		daemon => \&app_daemon,
		conf => <<'END',
upstream app {
    server 127.0.0.1:%%PORT_8081%%;
}

server {
    listen       127.0.0.1:%%PORT_8443%% ssl;
    http2        on;
    server_name  localhost;

    ssl_certificate     %%TESTDIR%%/localhost.crt;
    ssl_certificate_key %%TESTDIR%%/localhost.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    location / {
        proxy_pass http://app;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen       127.0.0.1:%%PORT_8080%%;
    server_name  localhost;
    return 301 https://$host$request_uri;
}
END
		files => {},
		requests => sub {
			my $seen = "GET /path?q=1 HTTP/1.1\x0d\x0a"
				. "X-Forwarded-Proto: https\x0d\x0aHost: app\x0d\x0a\x0d\x0a";
			my $app = app('GET', '/path?q=1', {}, $seen);
			return (
				['GET', '/path?q=1', {}, '301 Moved Permanently',
					{ 'Content-Type' => 'text/html',
						'Location' => 'https://localhost/path?q=1' },
					page('301 Moved Permanently')],
				[@$app[0 .. 5], { tls => 'TLSv1_2' }],
				[@$app[0 .. 5], { tls => 'TLSv1_3' }],
				[@$app[0 .. 3], { %{$app->[4]}, Connection => undef }, $app->[5],
					{ h2 => 1 }],
			);
		},
	},
);

# a proxy setup: NAME, what comes before its server, the value its location /
# sets Connection to, and that value for a request without Upgrade. The app
# is the recording upstream on port 8081 (see "app_daemon"); nothing listens
# on 8082.
sub proxy_setup {
	my ($name, $before, $connection, $plain) = @_;
	return {
		name => $name,
		daemon => \&app_daemon,
		conf => $before . <<"END",
upstream app {
    server 127.0.0.1:%%PORT_8081%%;
}

server {
    listen       127.0.0.1:%%PORT_8080%%;
    server_name  localhost;

    location / {
        proxy_pass http://app;
        proxy_http_version 1.1;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection $connection;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }

    location /plain/ {
        proxy_pass http://app;
    }

    location /direct/ {
        proxy_pass http://127.0.0.1:%%PORT_8081%%;
    }

    location /down/ {
        proxy_pass http://127.0.0.1:%%PORT_8082%%;
    }
}
END
		files => {},
		requests => sub {
			my $set = "Host: localhost\x0d\x0aX-Real-IP: 127.0.0.1\x0d\x0a"
				. "X-Forwarded-For: 127.0.0.1\x0d\x0aX-Forwarded-Proto: http\x0d\x0a";
			my $proxied = sub {
				my ($line, $more) = @_;
				return "$line\x0d\x0aConnection: $plain\x0d\x0a$set"
					. ($more // "\x0d\x0a");
			};
			my $ws = "GET /ws HTTP/1.1\x0d\x0aUpgrade: websocket\x0d\x0a"
				. "Connection: upgrade\x0d\x0a$set"
				. "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\x0d\x0a"
				. "Sec-WebSocket-Version: 13\x0d\x0a\x0d\x0a";
			return (
				app('GET', '/', {}, $proxied->('GET / HTTP/1.1')),
				app('GET', '/path?q=1', {},
					$proxied->('GET /path?q=1 HTTP/1.1')),
				app('POST', '/api/items',
					{ 'Content-Type' => 'application/json' },
					$proxied->('POST /api/items HTTP/1.1',
						"Content-Length: 7\x0d\x0a"
						. "Content-Type: application/json\x0d\x0a\x0d\x0a"
						. '{"a":1}'),
					'{"a":1}'),
				# nginx's defaults upstream: the version and Connection (#631)
				app('GET', '/plain/', {}, "GET /plain/ HTTP/1.1\x0d\x0a"
					. "Host: app\x0d\x0a\x0d\x0a"),
				app('GET', '/direct/', {}, "GET /direct/ HTTP/1.1\x0d\x0a"
					. 'Host: 127.0.0.1:' . port(8081) . "\x0d\x0a\x0d\x0a"),
				['GET', '/down/', {}, '502 Bad Gateway',
					{ 'Content-Type' => 'text/html' }, page('502 Bad Gateway')],
				['GET', '/ws', {}, '101 Switching Protocols',
					{ 'Connection' => 'upgrade', 'Upgrade' => 'websocket',
						'Sec-WebSocket-Accept' =>
							's3pPLMBiTxaQ9kYGzzhZRbK+xOo=' },
					"hello\n$ws", { websocket => 'hello' }],
			);
		},
	};
}

# a request the app answers: what it answers is what it received
sub app {
	my ($method, $uri, $extra, $seen, $body) = @_;
	return [$method, $uri, $extra, '200 OK',
		{ 'Content-Type' => 'text/plain', 'Content-Length' => length $seen },
		$seen, defined $body ? { body => $body } : {}];
}

# a request PHP-FPM answers, to index.php unless PARAMS give SCRIPT_NAME: the
# responder answers with the params it received and the body; LOCATION is the
# location the request ends in when try_files passes it on to another
sub fpm {
	my ($method, $uri, $extra, $params, $body, $location) = @_;
	my %env = (SCRIPT_NAME => '/index.php', QUERY_STRING => '',
		REQUEST_METHOD => $method, CONTENT_TYPE => '', CONTENT_LENGTH => '',
		REQUEST_URI => $uri, DOCUMENT_ROOT => "$d/php/html",
		SERVER_PROTOCOL => 'HTTP/1.1', REQUEST_SCHEME => 'http',
		GATEWAY_INTERFACE => 'CGI/1.1', REMOTE_ADDR => '127.0.0.1',
		SERVER_ADDR => '127.0.0.1', SERVER_PORT => port(8080),
		SERVER_NAME => '', REDIRECT_STATUS => 200, PATH_INFO => '',
		HTTP_HOST => 'localhost', HTTP_CONNECTION => 'close', %$params);
	$env{DOCUMENT_URI} //= $env{SCRIPT_NAME};
	$env{SCRIPT_FILENAME} //= "$d/php/html$env{SCRIPT_NAME}";
	my $seen = join('', map { lc . "=$env{$_}\n" } sort keys %env)
		. "\n" . ($body // '');
	return [$method, $uri, $extra, '200 OK',
		{ 'Content-Type' => 'text/plain', 'Content-Length' => length $seen },
		$seen, { defined $body ? (body => $body) : (),
			defined $location ? (location => $location) : () }];
}

###############################################################################

# The explain items that apply to REQUEST of SETUP, with what nginx did: the
# server's listen address; the location the request ends in, by its
# arguments as written ("none" for none): the one the URI search takes,
# found in the conf as nginx finds it, or the one the request names when
# try_files passes it on (on nginx, the X-Twinx-Location header of nginx's
# answer says which location nginx chose, see "located_conf"); and,
# when the request reached the upstream, the request line URI and the headers
# the location sets (proxy_set_header, and Host) as the recording
# upstream got them, or the params the FastCGI responder got but HTTP_*. When the
# upstream got the request from a location that does not pass to it, as
# try_files passed it on and the request names no LOCATION, the upstream
# items are not counted and are named in "-runtime".
sub explain_expected {
	my ($setup, $request) = @_;
	return $setup->{expected}{$request} //= do {
		my ($method, $uri, $extra, $status, $headers, $body, $how) = @$request;
		my ($port, $l) = location_of($setup, $request);
		my %e = (server => '127.0.0.1:' . port($port),
			location => $l ? $l->[0] : 'none');
		my %seen = seen_items($setup, $how, $body, $l ? $l->[1] : '');
		my @runtime = grep { $seen{$_} eq 'runtime' } keys %seen;
		%e = (%e, map { $_ => $seen{$_} } grep { $seen{$_} ne 'runtime' } keys %seen);
		$e{-runtime} = [sort @runtime] if @runtime;
		\%e;
	};
}

# The port REQUEST goes to, and the location of SETUP's server there that
# the URI search takes, or the one REQUEST names: [its arguments, its block]
sub location_of {
	my ($setup, $request) = @_;
	my ($uri, $how) = @$request[1, 6];
	$how //= {};
	my $port = $how->{tls} || $how->{h2} ? 8443 : 8080;
	my @servers = $setup->{conf} =~ /^(server \{\n.*?\n\})$/msg;
	my ($server) = grep { /listen\s+127\.0\.0\.1:%%PORT_$port%%/ } @servers;
	my @l;
	push @l, [$1, $2] while $server =~ /^    location ([^{]*?) \{\n(.*?)^    \}$/msg;
	if (defined $how->{location}) {
		my ($named) = grep { $_->[0] eq $how->{location} } @l;
		return ($port, $named);
	}
	(my $path = $uri) =~ s/\?.*//;
	my ($prefix, $plen);
	for (@l) {
		my $m = $_->[0];
		if ($m =~ /^= (.*)$/) {
			return ($port, $_) if $path eq $1;
			next;
		}
		next if $m =~ /^~/;
		my $p = $m =~ s/^\^~ //r;
		($prefix, $plen) = ($_, length $p)
			if substr($path, 0, length $p) eq $p && (!defined $plen || length $p > $plen);
	}
	return ($port, $prefix) if $prefix && $prefix->[0] =~ /^\^~/;
	for (@l) {
		my ($op, $re) = $_->[0] =~ /^(~\*?) (.*)$/ or next;
		return ($port, $_) if $op eq '~' ? $path =~ /$re/ : $path =~ /$re/i;
	}
	return ($port, $prefix);
}

# The upstream items in BODY, an answer of SETUP's daemon to a request HOW
# sent, for the location BLOCK: "runtime" for one the location does not pass
# to, as try_files passed it on
sub seen_items {
	my ($setup, $how, $body, $block) = @_;
	my $daemon = $setup->{daemon} // 0;
	$body = $body =~ s/^\Q$how->{websocket}\E\n//r if defined $how->{websocket};
	my %seen;
	if ($daemon == \&app_daemon && $body =~ m!^[A-Z]+ (\S+) HTTP/1\.1\x0d\x0a!) {
		my $uri = $1;
		return (upstream_uri => 'runtime', proxy_headers => 'runtime')
			unless $block =~ /proxy_pass/;
		my %names = map { lc $_ => 1 } 'Host', $block =~ /proxy_set_header\s+(\S+)/g;
		my ($head) = split /\x0d\x0a\x0d\x0a/, $body, 2;
		my @lines = split /\x0d\x0a/, $head;
		%seen = (upstream_uri => $uri, proxy_headers => join('; ', sort
			grep { $names{lc((split /: /)[0])} } @lines[1 .. $#lines]));
	}
	if ($daemon == \&fpm_daemon && $body =~ /^\w+=[^\n]*\n/) {
		return (fastcgi_params => 'runtime') unless $block =~ /fastcgi_pass/;
		my ($params) = split /\n\n/, $body, 2;
		%seen = (fastcgi_params => join('|', sort grep { !/^http_/ }
			split /\n/, $params));
	}
	return %seen;
}

# On nginx, the explain items as nginx's answer to REQUEST shows them, with
# HEAD and GOT its head and body: the server from the port (the checks of the
# answer above pin what it did), the location from the X-Twinx-Location
# header "located_conf" adds, and the upstream items from what the upstream
# got
sub nginx_did {
	my ($setup, $request, $head, $got) = @_;
	my ($port, $l) = location_of($setup, $request);
	my ($n) = $head =~ /\x0d\x0aX-Twinx-Location: (\d+|none)(?=\x0d\x0a|\z)/i;
	return (server => '127.0.0.1:' . port($port),
		location => !defined $n ? 'no X-Twinx-Location'
			: $n eq 'none' ? 'none' : $setup->{located}[$n],
		seen_items($setup, $request->[6] // {}, $got, $l ? $l->[1] : ''));
}

# For the nginx run only: SETUP's conf with an "add_header X-Twinx-Location
# N always" in each location, N its place in the conf, so that nginx's
# answer names the location it chose (a value cannot hold the location's own
# arguments, as "$" ends a variable there). Every location gets one, so the
# inheritance of add_header from the server is lost alike everywhere; none
# of the setups has one there.
sub located_conf {
	my ($setup) = @_;
	my $n = 0;
	my $conf = $setup->{conf};
	$conf =~ s#^([ \t]*)location ([^\{]*?) \{\n#
		push @{$setup->{located}}, $2;
		"$1location $2 {\n$1    add_header X-Twinx-Location \"" . $n++ . "\" always;\n"
	#mge;
	# and "none" in each server, for an answer made before the location search
	$conf =~ s#^(server \{\n)#$1    add_header X-Twinx-Location "none" always;\n#mg;
	return $conf;
}

# On twinx, the explain items of "twinx explain" for REQUEST
sub twinx_explain {
	my ($setup, $request) = @_;
	my ($method, $uri, $extra, undef, undef, undef, $how) = @$request;
	$how //= {};
	my $tls = $how->{tls} || $how->{h2};
	my $url = ($tls ? 'https' : 'http') . '://127.0.0.1:'
		. port($tls ? 8443 : 8080) . $uri;
	my %h = (Host => 'localhost', %$extra);
	$h{'Content-Length'} = length $how->{body} if defined $how->{body};
	%h = (%h, Upgrade => 'websocket', Connection => 'Upgrade',
		'Sec-WebSocket-Key' => 'dGhlIHNhbXBsZSBub25jZQ==',
		'Sec-WebSocket-Version' => 13) if defined $how->{websocket};
	my $cmd = "$Test::Nginx::NGINX explain $d/nginx.conf $method '$url'"
		. join('', map { " -H '$_: $h{$_}'" } sort keys %h) . ' 2>&1';
	my $out = `$cmd`;
	my @servers = $out =~ /^server \S+ listen (\S+)/mg;
	my @locations = $out =~ /^location (?:\S+ )?(.*)$/mg;
	my @uris = $out =~ /^uri \S+ (.*)$/mg;
	my (@sent, @params, @unevaluated, @punevaluated);
	while ($out =~ /^proxy_header \S+ (unevaluated )?([^:\s]+): (.*)$/mg) {
		my ($u, $n, $v) = ($1, $2, $3);
		next if $n eq '*';
		if ($u) { push @unevaluated, "$n: $v" } elsif (length $v) { push @sent, "$n: $v" }
	}
	while ($out =~ /^fastcgi_param \S+ (unevaluated )?(\S+): ?(.*)$/mg) {
		my ($u, $n, $v) = ($1, $2, $3);
		# the responder leaves these out
		next if $n =~ /^(REMOTE_PORT|SERVER_SOFTWARE)$/;
		if ($u) { push @punevaluated, "$n: $v" } else { push @params, lc($n) . "=$v" }
	}
	return (
		server => $servers[-1] // "explain: $out",
		location => @locations ? $locations[-1]
			: "explain: $out",
		upstream_uri => $uris[-1] // 'none',
		proxy_headers => @unevaluated
			? 'unevaluated ' . join('; ', @unevaluated) : join('; ', sort @sent),
		fastcgi_params => @punevaluated
			? 'unevaluated ' . join('; ', @punevaluated) : join('|', sort @params),
	);
}

###############################################################################

# Content-Length, Last-Modified, ETag and Accept-Ranges of a file nginx sends
sub file {
	my ($path) = @_;
	my @st = stat("$d/$path") or die "$path: $!";
	my $old = POSIX::setlocale(POSIX::LC_TIME(), 'C');
	my $lm = POSIX::strftime('%a, %d %b %Y %H:%M:%S GMT', gmtime $st[9]);
	POSIX::setlocale(POSIX::LC_TIME(), $old);
	return ('Content-Length' => $st[7], 'Last-Modified' => $lm,
		'ETag' => sprintf('"%x-%x"', $st[9], $st[7]),
		'Accept-Ranges' => 'bytes');
}

# the HTTP date SECONDS after the Date header of HEAD
sub date_after {
	my ($head, $seconds) = @_;
	my ($day, $mon, $year, $h, $m, $s) = $head =~
		/\x0d\x0aDate: \w+, (\d+) (\w+) (\d+) (\d+):(\d+):(\d+) GMT/i
		or return 'no Date';
	my %months;
	@months{qw/Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec/} = 0 .. 11;
	require Time::Local;
	my $time = Time::Local::timegm($s, $m, $h, $day, $months{$mon}, $year);
	my $old = POSIX::setlocale(POSIX::LC_TIME(), 'C');
	my $date = POSIX::strftime('%a, %d %b %Y %H:%M:%S GMT',
		gmtime($time + $seconds));
	POSIX::setlocale(POSIX::LC_TIME(), $old);
	return $date;
}

# BODY unchunked if HEAD says it is chunked, and then uncompressed
sub gunzip {
	my ($head, $body) = @_;
	if ($head =~ /\x0d\x0aTransfer-Encoding: chunked\x0d\x0a/i) {
		my $plain = '';
		while ($body =~ s/^([0-9a-f]+)[^\x0d]*\x0d\x0a//i) {
			my $n = hex $1;
			last if $n == 0;
			$plain .= substr($body, 0, $n, '');
			$body =~ s/^\x0d\x0a//;
		}
		$body = $plain;
	}
	require IO::Uncompress::Gunzip;
	my $out;
	IO::Uncompress::Gunzip::gunzip(\$body => \$out) or return "not gzip: $body";
	return $out;
}

# METHOD URI as HTTP/2 over TLS to port 8443, its answer written as an
# HTTP/1.1 head, with STATUS's reason if the code is STATUS's, and the body
sub h2 {
	my ($method, $uri, $status) = @_;
	my $s = Test::Nginx::HTTP2->new(port(8443), SSL => 1, alpn => 'h2')
		or return '';
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => $method, mode => 0 },
		{ name => ':scheme', value => 'https', mode => 0 },
		{ name => ':path', value => $uri, mode => 2 },
		{ name => ':authority', value => 'localhost', mode => 1 } ]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my %h = %{$headers->{headers} || {}};
	my $code = delete $h{':status'} // '';
	my $line = $status =~ /^\Q$code\E / ? $status : $code;
	return "HTTP/1.1 $line\x0d\x0a"
		. join('', map { "$_: $h{$_}\x0d\x0a" } sort keys %h) . "\x0d\x0a"
		. join('', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames);
}

# the page nginx generates for a status; NAME is the server's name
sub page {
	my ($status) = @_;
	return "<html>\x0d\x0a<head><title>$status</title></head>\x0d\x0a<body>\x0d\x0a"
		. "<center><h1>$status</h1></center>\x0d\x0a<hr><center>NAME</center>\x0d\x0a"
		. "</body>\x0d\x0a</html>\x0d\x0a";
}

# reads from S until the head is in, then LENGTH more bytes if given
sub read_head {
	my ($s, $more) = @_;
	my $r = '';
	while ($r !~ /\x0d\x0a\x0d\x0a/ || defined $more
		&& length($r) - index($r, "\x0d\x0a\x0d\x0a") - 4 < $more->($r))
	{
		IO::Select->new($s)->can_read(3) or last;
		$s->sysread(my $buf, 4096) or last;
		$r .= $buf;
	}
	return $r;
}

# reads exactly N bytes from S
sub read_n {
	my ($s, $n) = @_;
	my $r = '';
	while (length $r < $n) {
		IO::Select->new($s)->can_read(3) or last;
		$s->sysread($r, $n - length $r, length $r) or last;
	}
	return $r;
}

# one WebSocket text frame, masked as a client sends it or not
sub frame {
	my ($payload, $masked) = @_;
	my $n = length $payload;
	my $head = pack('C', 0x81) . ($n < 126 ? pack('C', $n | ($masked ? 0x80 : 0))
		: pack('Cn', 126 | ($masked ? 0x80 : 0), $n));
	return $head . $payload unless $masked;
	my $mask = 'abcd';
	return $head . $mask . ($payload ^ substr($mask x ($n / 4 + 1), 0, $n));
}

# the payload of the frame read from S
sub read_frame {
	my ($s) = @_;
	my ($b0, $b1) = unpack('CC', read_n($s, 2) . "\0\0");
	my $n = $b1 & 0x7f;
	$n = unpack('n', read_n($s, 2) . "\0\0") if $n == 126;
	my $mask = $b1 & 0x80 ? read_n($s, 4) : undef;
	my $payload = read_n($s, $n);
	$payload ^= substr($mask x ($n / 4 + 1), 0, length $payload) if defined $mask;
	return $payload;
}

# a WebSocket upgrade of URI, then MESSAGE sent and one frame read: the
# answer's head and the frame's payload as its body
sub websocket {
	my ($uri, $message) = @_;
	my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port(8080))
		or return '';
	$s->print("GET $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
		. "Upgrade: websocket\x0d\x0aConnection: Upgrade\x0d\x0a"
		. "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\x0d\x0a"
		. "Sec-WebSocket-Version: 13\x0d\x0a\x0d\x0a");
	my $head = read_head($s);
	return $head unless $head =~ /^HTTP\/1\.1 101 /;
	$s->print(frame($message, 1));
	return $head . read_frame($s);
}

# the recording upstream: it answers with what it received, the head and
# the body; on a WebSocket upgrade it answers 101 and echoes one frame,
# the message and then what it received
sub app_daemon {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(Proto => 'tcp', LocalHost => '127.0.0.1',
		LocalPort => $port, Listen => 5, Reuse => 1)
		or die "Can't create listening socket: $!\n";
	local $SIG{PIPE} = 'IGNORE';
	while (my $c = $server->accept()) {
		$c->autoflush(1);
		my $seen = read_head($c,
			sub { $_[0] =~ /\x0d\x0aContent-Length: (\d+)/i ? $1 : 0 });
		if ($seen =~ /\x0d\x0aUpgrade: websocket\x0d\x0a/i) {
			print $c "HTTP/1.1 101 Switching Protocols\x0d\x0a"
				. "Upgrade: websocket\x0d\x0aConnection: Upgrade\x0d\x0a"
				. "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\x0d\x0a\x0d\x0a";
			print $c frame(read_frame($c) . "\n$seen");
		} else {
			print $c "HTTP/1.1 200 OK\x0d\x0aContent-Type: text/plain\x0d\x0a"
				. 'Content-Length: ' . length($seen) . "\x0d\x0a"
				. "Connection: close\x0d\x0a\x0d\x0a$seen";
		}
		close $c;
	}
}

# the FastCGI responder, for PHP-FPM: it answers with the params it received,
# one name=value line each, the name in lower case (a "NAME" in the body
# would be taken for the server's name), sorted, and after an empty line the
# body; but REMOTE_PORT, which changes, SERVER_SOFTWARE, which names the
# server, and FCGI_ROLE, which the FCGI module adds
sub fpm_daemon {
	my ($port) = @_;
	require FCGI;
	my ($in, $out, $err) = map { IO::Handle->new() } 1 .. 3;
	my %env;
	my $socket = FCGI::OpenSocket('127.0.0.1:' . $port, 5);
	my $request = FCGI::Request($in, $out, $err, \%env, $socket);
	while ($request->Accept() >= 0) {
		my $body = '';
		$in->read($body, $env{CONTENT_LENGTH}) if $env{CONTENT_LENGTH};
		my $seen = join('', map { lc . "=$env{$_}\n" }
			grep { !/^(REMOTE_PORT|SERVER_SOFTWARE|FCGI_ROLE)$/ } sort keys %env)
			. "\n" . $body;
		print $out "Content-Type: text/plain\x0d\x0a"
			. 'Content-Length: ' . length($seen) . "\x0d\x0a\x0d\x0a$seen";
		$request->Finish();
	}
	FCGI::CloseSocket($socket);
}

# the image's fastcgi_params, as shipped
my $fastcgi_params = <<'END';

fastcgi_param  QUERY_STRING       $query_string;
fastcgi_param  REQUEST_METHOD     $request_method;
fastcgi_param  CONTENT_TYPE       $content_type;
fastcgi_param  CONTENT_LENGTH     $content_length;

fastcgi_param  SCRIPT_NAME        $fastcgi_script_name;
fastcgi_param  REQUEST_URI        $request_uri;
fastcgi_param  DOCUMENT_URI       $document_uri;
fastcgi_param  DOCUMENT_ROOT      $document_root;
fastcgi_param  SERVER_PROTOCOL    $server_protocol;
fastcgi_param  REQUEST_SCHEME     $scheme;
fastcgi_param  HTTPS              $https if_not_empty;

fastcgi_param  GATEWAY_INTERFACE  CGI/1.1;
fastcgi_param  SERVER_SOFTWARE    nginx/$nginx_version;

fastcgi_param  REMOTE_ADDR        $remote_addr;
fastcgi_param  REMOTE_PORT        $remote_port;
fastcgi_param  SERVER_ADDR        $server_addr;
fastcgi_param  SERVER_PORT        $server_port;
fastcgi_param  SERVER_NAME        $server_name;

# PHP only, required if PHP was built with --enable-force-cgi-redirect
fastcgi_param  REDIRECT_STATUS    200;
END

my $mime = <<'END';

types {
    text/html                                        html htm shtml;
    text/css                                         css;
    text/xml                                         xml;
    image/gif                                        gif;
    image/jpeg                                       jpeg jpg;
    application/javascript                           js;
    application/atom+xml                             atom;
    application/rss+xml                              rss;

    text/mathml                                      mml;
    text/plain                                       txt;
    text/vnd.sun.j2me.app-descriptor                 jad;
    text/vnd.wap.wml                                 wml;
    text/x-component                                 htc;

    image/avif                                       avif;
    image/png                                        png;
    image/svg+xml                                    svg svgz;
    image/tiff                                       tif tiff;
    image/vnd.wap.wbmp                               wbmp;
    image/webp                                       webp;
    image/x-icon                                     ico;
    image/x-jng                                      jng;
    image/x-ms-bmp                                   bmp;

    font/woff                                        woff;
    font/woff2                                       woff2;

    application/java-archive                         jar war ear;
    application/json                                 json;
    application/mac-binhex40                         hqx;
    application/msword                               doc;
    application/pdf                                  pdf;
    application/postscript                           ps eps ai;
    application/rtf                                  rtf;
    application/vnd.apple.mpegurl                    m3u8;
    application/vnd.google-earth.kml+xml             kml;
    application/vnd.google-earth.kmz                 kmz;
    application/vnd.ms-excel                         xls;
    application/vnd.ms-fontobject                    eot;
    application/vnd.ms-powerpoint                    ppt;
    application/vnd.oasis.opendocument.graphics      odg;
    application/vnd.oasis.opendocument.presentation  odp;
    application/vnd.oasis.opendocument.spreadsheet   ods;
    application/vnd.oasis.opendocument.text          odt;
    application/vnd.openxmlformats-officedocument.presentationml.presentation
                                                     pptx;
    application/vnd.openxmlformats-officedocument.spreadsheetml.sheet
                                                     xlsx;
    application/vnd.openxmlformats-officedocument.wordprocessingml.document
                                                     docx;
    application/vnd.wap.wmlc                         wmlc;
    application/wasm                                 wasm;
    application/x-7z-compressed                      7z;
    application/x-cocoa                              cco;
    application/x-java-archive-diff                  jardiff;
    application/x-java-jnlp-file                     jnlp;
    application/x-makeself                           run;
    application/x-perl                               pl pm;
    application/x-pilot                              prc pdb;
    application/x-rar-compressed                     rar;
    application/x-redhat-package-manager             rpm;
    application/x-sea                                sea;
    application/x-shockwave-flash                    swf;
    application/x-stuffit                            sit;
    application/x-tcl                                tcl tk;
    application/x-x509-ca-cert                       der pem crt;
    application/x-xpinstall                          xpi;
    application/xhtml+xml                            xhtml;
    application/xspf+xml                             xspf;
    application/zip                                  zip;

    application/octet-stream                         bin exe dll;
    application/octet-stream                         deb;
    application/octet-stream                         dmg;
    application/octet-stream                         iso img;
    application/octet-stream                         msi msp msm;

    audio/midi                                       mid midi kar;
    audio/mpeg                                       mp3;
    audio/ogg                                        ogg;
    audio/x-m4a                                      m4a;
    audio/x-realaudio                                ra;

    video/3gpp                                       3gpp 3gp;
    video/mp2t                                       ts;
    video/mp4                                        mp4;
    video/mpeg                                       mpeg mpg;
    video/quicktime                                  mov;
    video/webm                                       webm;
    video/x-flv                                      flv;
    video/x-m4v                                      m4v;
    video/x-mng                                      mng;
    video/x-ms-asf                                   asx asf;
    video/x-ms-wmv                                   wmv;
    video/x-msvideo                                  avi;
}
END

# the official image's nginx.conf: no user (the test runs unprivileged),
# and the test's own paths for the logs and the includes
sub main_conf {
	my ($name) = @_;
	return <<"END";

%%TEST_GLOBALS%%

daemon off;
worker_processes  auto;

events {
    worker_connections  1024;
}

http {
    %%TEST_GLOBALS_HTTP%%

    include       %%TESTDIR%%/mime.types;
    default_type  application/octet-stream;

    log_format  main  '\$remote_addr - \$remote_user [\$time_local] "\$request" '
                      '\$status \$body_bytes_sent "\$http_referer" '
                      '"\$http_user_agent" "\$http_x_forwarded_for"';

    access_log  %%TESTDIR%%/access.log  main;

    sendfile        on;

    keepalive_timeout  65;

    include %%TESTDIR%%/$name/conf.d/*.conf;
}

END
}

$t->write_file('mime.types', $mime);
$t->write_file('openssl.conf', <<'END');
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
END
system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";
$t->write_file('fastcgi_params', $fastcgi_params);

my $planned = 0;
for my $setup (@setups) {
	my $name = $setup->{name};
	mkdir "$d/$name";
	mkdir "$d/$name/conf.d";
	for my $path (sort keys %{$setup->{files}}) {
		my $dir = "$d/$name";
		for my $part (split m!/!, $path =~ m!^(.*)/! ? $1 : q//) {
			$dir .= "/$part";
			mkdir $dir;
		}
		$t->write_file("$name/$path", $setup->{files}{$path});
	}
	$t->write_file_expand("$name/conf.d/default.conf",
		$twinx ? $setup->{conf} : located_conf($setup));
	$setup->{list} = [ $setup->{requests}->() ];
	$planned += @{$setup->{list}} * (2 + @compared);
	$planned += grep { !/^-/ } keys %{explain_expected($setup, $_)}
		for @{$setup->{list}};
}

$t->plan($planned);

###############################################################################

my ($passed, $total) = (0, 0);
my @counts;
my %explained = map { $_ => { right => 0, all => 0, unevaluated => 0 } } @items;

for my $setup (@setups) {
	my $name = $setup->{name};
	$t->write_file_expand('nginx.conf', main_conf($name));
	$t->run_daemon($setup->{daemon}, port(8081)) if $setup->{daemon};
	$t->run();
	$t->waitforsocket('127.0.0.1:' . port(8081)) if $setup->{daemon};

	my $ok = 0;
	for my $request (@{$setup->{list}}) {
		my ($method, $uri, $extra, $status, $headers, $body, $how) = @$request;
		$how //= {};
		my $what = "$name, $method $uri"
			. join('', map { ", $_" } sort keys %$extra)
			. ($how->{tls} ? ", $how->{tls}" : '') . ($how->{h2} ? ', h2' : '');
		my $sent = $how->{body} // '';
		my %fields = (%$extra,
			length $sent ? ('Content-Length' => length $sent) : ());
		my $raw = "$method $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
			. join('', map { "$_: $fields{$_}\x0d\x0a" } sort keys %fields)
			. "Connection: close\x0d\x0a\x0d\x0a$sent";
		my $r = defined $how->{websocket} ? websocket($uri, $how->{websocket})
			: $how->{h2} ? h2($method, $uri, $status)
			: $how->{tls} ? http($raw, PeerAddr => '127.0.0.1:' . port(8443),
				SSL => 1, SSL_version => $how->{tls})
			: http($raw);
		my ($head, $got) = split /\x0d\x0a\x0d\x0a/, $r // '', 2;
		$head //= '';
		$got //= '';
		$got = gunzip($head, $got) if $how->{gunzip};
		my ($server) = $head =~ /\x0d\x0aServer: ([^\x0d]*)\x0d\x0a/i;
		$server //= '';

		my $all = like($head, qr/^HTTP\/1\.1 \Q$status\E\x0d\x0a/, "$what, status");
		my %expected = (Connection => 'close', %$headers);
		for my $field (@compared) {
			my @values = $head =~ /\x0d\x0a\Q$field\E: ([^\x0d]*)(?=\x0d\x0a|\z)/gi;
			my $want = $expected{$field};
			$want = $want->($head) if ref $want eq 'CODE';
			# a generated page's length depends on the server's name in it
			$want = length($body =~ s/NAME/$server/r)
				if $field eq 'Content-Length' && $body =~ /NAME/;
			$all &= is(join(', ', @values), $want // '', "$what, $field");
		}
		$all &= is($got, $body =~ s/NAME/$server/r, "$what, body");
		$ok++ if $all;

		# what explain says of the request, on twinx, or what nginx's answer
		# shows of the same items, on nginx
		my $expected = explain_expected($setup, $request);
		next unless %$expected;
		my %said = $twinx ? twinx_explain($setup, $request)
			: nginx_did($setup, $request, $head, $got);
		for my $item (grep { exists $expected->{$_} } @items) {
			$explained{$item}{all}++;
			if (($said{$item} // '') =~ /unevaluated/) {
				$explained{$item}{unevaluated}++;
				diag("explain $item unevaluated: $what: $said{$item}");
			}
			$explained{$item}{right}++
				if is($said{$item}, $expected->{$item}, "$what, explain $item");
		}
		diag("explain $_ not counted: $what: try_files passes it on")
			for @{$expected->{-runtime} // []};
	}

	$t->stop();
	$t->stop_daemons();

	my $count = @{$setup->{list}};
	push @counts, "$name: $ok of $count requests";
	$passed += $ok;
	$total += $count;
}

my $setups_passed = grep { /: (\d+) of \1 / } @counts;
diag($_) for @counts;
diag("setups: $passed of $total requests, over $setups_passed of "
	. scalar(@setups) . " setups");
diag("explain $_: $explained{$_}{right} of $explained{$_}{all}"
	. ($explained{$_}{unevaluated} ? " ($explained{$_}{unevaluated} unevaluated)" : ''))
	for @items;

###############################################################################
