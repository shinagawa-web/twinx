#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: common docker-compose
# setups, end to end (#654). Each setup is a whole configuration in the shape
# the official nginx image uses: its nginx.conf, unchanged but for the paths
# the test needs, its mime.types as shipped, and one conf.d/*.conf server as
# docker-compose users write it. Each setup has a fixed list of requests, and
# every answer must be nginx's: the status, the headers in @compared (each
# present with the value expected, or absent) and the body. The same file
# runs on nginx and on twinx; passing on nginx shows the expected values are
# right.
#
# To add a setup, push one more entry onto @setups: its name, its conf.d
# server (listening on 127.0.0.1:%%PORT_8080%%, the setup's files under
# %%TESTDIR%%/<name>/), its files, and a sub giving its requests. Each setup
# runs on its own, with a fresh start of the server.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use POSIX ();

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/);
my $d = $t->testdir();

# the headers compared on every answer
my @compared = qw/Content-Type Content-Length Location Last-Modified ETag
	Accept-Ranges Connection/;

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
# line, the value of each compared header (undef or left out for absent),
# and the body ("page" gives the body nginx generates for a status, with the
# server's own name in it)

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
);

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

# the page nginx generates for a status; NAME is the server's name
sub page {
	my ($status) = @_;
	return "<html>\x0d\x0a<head><title>$status</title></head>\x0d\x0a<body>\x0d\x0a"
		. "<center><h1>$status</h1></center>\x0d\x0a<hr><center>NAME</center>\x0d\x0a"
		. "</body>\x0d\x0a</html>\x0d\x0a";
}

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

my $planned = 0;
for my $setup (@setups) {
	my $name = $setup->{name};
	mkdir "$d/$name";
	mkdir "$d/$name/conf.d";
	for my $path (sort keys %{$setup->{files}}) {
		my $dir = "$d/$name";
		for my $part (split m!/!, $path =~ s!/[^/]*$!!r) {
			$dir .= "/$part";
			mkdir $dir;
		}
		$t->write_file("$name/$path", $setup->{files}{$path});
	}
	$t->write_file_expand("$name/conf.d/default.conf", $setup->{conf});
	$setup->{list} = [ $setup->{requests}->() ];
	$planned += @{$setup->{list}} * (2 + @compared);
}

$t->plan($planned);

###############################################################################

my ($passed, $total) = (0, 0);
my @counts;

for my $setup (@setups) {
	my $name = $setup->{name};
	$t->write_file_expand('nginx.conf', main_conf($name));
	$t->run();

	my $ok = 0;
	for my $request (@{$setup->{list}}) {
		my ($method, $uri, $extra, $status, $headers, $body) = @$request;
		my $what = "$name, $method $uri"
			. join('', map { ", $_" } sort keys %$extra);
		my $r = http("$method $uri HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a"
			. join('', map { "$_: $extra->{$_}\x0d\x0a" } sort keys %$extra)
			. "Connection: close\x0d\x0a\x0d\x0a");
		my ($head, $got) = split /\x0d\x0a\x0d\x0a/, $r // '', 2;
		$head //= '';
		$got //= '';
		my ($server) = $head =~ /\x0d\x0aServer: ([^\x0d]*)\x0d\x0a/i;
		$server //= '';

		my $all = like($head, qr/^HTTP\/1\.1 \Q$status\E\x0d\x0a/, "$what, status");
		my %expected = (Connection => 'close', %$headers);
		for my $field (@compared) {
			my @values = $head =~ /\x0d\x0a\Q$field\E: ([^\x0d]*)(?=\x0d\x0a|\z)/gi;
			my $want = $expected{$field};
			# a generated page's length depends on the server's name in it
			$want = length($body =~ s/NAME/$server/r)
				if $field eq 'Content-Length' && $body =~ /NAME/;
			$all &= is(join(', ', @values), $want // '', "$what, $field");
		}
		$all &= is($got, $body =~ s/NAME/$server/r, "$what, body");
		$ok++ if $all;
	}

	$t->stop();

	my $count = @{$setup->{list}};
	push @counts, "$name: $ok of $count requests";
	$passed += $ok;
	$total += $count;
}

my $setups_passed = grep { /: (\d+) of \1 / } @counts;
diag($_) for @counts;
diag("setups: $passed of $total requests, over $setups_passed of "
	. scalar(@setups) . " setups");

###############################################################################
