#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;
use Test::Nginx::HTTP2;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl http_v2 http_v3 proxy fastcgi dav cryptx/)
	->has(qw/limit_req rewrite/)->has_daemon('openssl')->plan(35);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    limit_req_zone  $server_port  zone=req:1m  rate=1r/m;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8082 http2;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        root  %%TESTDIR%%/empty;

        location /app/ {
            error_page  404 405  = @app;
        }

        location /fcgi/ {
            error_page  404 405  = @fcgi;
        }

        location /put/ {
            error_page  404 405  = @put;
        }

        location /return/ {
            error_page  404  = @app;
            return      404;
        }

        location /limited/ {
            limit_req   zone=req;
            error_page  503  = @put;
        }

        location /uri/ {
            error_page  404 405  = /proxied;
        }

        location /static/ {
            error_page  404 405  /page.html;
        }

        location @app {
            proxy_pass  http://127.0.0.1:8081;
        }

        location @fcgi {
            fastcgi_pass   127.0.0.1:8081;
            fastcgi_param  CONTENT_LENGTH  $content_length;
        }

        location @put {
            root                  %%TESTDIR%%/up;
            dav_methods           PUT;
            create_full_put_path  on;
        }

        location /proxied {
            proxy_pass  http://127.0.0.1:8081;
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

mkdir "$d/empty";
mkdir "$d/empty/static";
mkdir "$d/up";
$t->write_file('empty/page.html', 'static page');

$t->run_daemon(\&backend, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $whole = '10:abcdefghij';
my %by = (1 => \&http1, 2 => \&http2, 3 => \&http3);

for my $version (1, 2, 3) {
	my $send = $by{$version};
	my $name = "HTTP/$version";

	for my $parts (['abcd', 'efghij'], ['', 'abcdefghij'], ['abcdefghij']) {
		my $how = join '+', map { length } @$parts;
		like($send->('POST', '/app/x', @$parts), qr/$whole$/,
			"$name - proxy_pass, $how");
		like($send->('POST', '/fcgi/x', @$parts), qr/$whole$/,
			"$name - fastcgi_pass, $how");

		my $file = "put/$version-$how";
		mkdir "$d/up/put";
		$t->write_file("up/$file", 'before');
		$send->('PUT', "/$file", @$parts);
		is($t->read_file("up/$file"), 'abcdefghij', "$name - PUT, $how");
	}

	like($send->('POST', '/return/x', 'abcd', 'efghij'), qr/$whole$/,
		"$name - return");
	like($send->('POST', '/uri/x', 'abcd', 'efghij'), qr/$whole$/,
		"$name - page of a URI");
}

http1('PUT', '/limited/first', 'abcd', 'efghij');
http1('PUT', '/limited/new', 'abcd', 'efghij');
is(-e "$d/up/limited/new" && $t->read_file('up/limited/new'), 'abcdefghij',
	'PUT after limit_req');

my $s = http(head('POST', '/static/x', 10) . 'abcd', start => 1);
my $got = '';
while ($got !~ /static page/ && IO::Select->new($s)->can_read(3)) {
	$s->sysread($got, 4096, length $got) or last;
}
like($got, qr/static page/, 'static page before the rest of the body');
close $s;

$t->stop();

sub head {
	my ($method, $uri, $length) = @_;
	return "$method $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Content-Length: $length\r\nConnection: close\r\n\r\n";
}

sub http1 {
	my ($method, $uri, $first, @rest) = @_;
	my $s = http(head($method, $uri, length join '', $first, @rest) . $first,
		start => 1);
	for my $part (@rest) {
		select undef, undef, undef, 0.2;
		print $s $part;
	}
	return http_end($s) // '';
}

sub fields {
	my ($method, $uri, @parts) = @_;
	return [
		{ name => ':method', value => $method },
		{ name => ':scheme', value => 'http' },
		{ name => ':path', value => $uri },
		{ name => ':authority', value => 'localhost' },
		{ name => 'content-length', value => length join '', @parts },
	];
}

sub http2 {
	my ($method, $uri, @parts) = @_;
	my $s = Test::Nginx::HTTP2->new(port(8082));
	my $sid = $s->new_stream(
		{ headers => fields($method, $uri, @parts), body_more => 1 });
	while (defined(my $part = shift @parts)) {
		$s->h2_body($part, { body_more => scalar @parts }) if length $part;
		select undef, undef, undef, 0.2 if @parts;
	}
	return body($s, $sid);
}

sub http3 {
	my ($method, $uri, @parts) = @_;
	my $s = Test::Nginx::HTTP3->new();
	my $sid = $s->new_stream({ body_more => 1,
		headers => [ map { { %$_, mode => 2 } }
			@{ fields($method, $uri, @parts) } ] });
	while (defined(my $part = shift @parts)) {
		$s->h3_body($part, $sid, { body_more => scalar @parts })
			if length $part;
		select undef, undef, undef, 0.2 if @parts;
	}
	return body($s, $sid);
}

sub body {
	my ($s, $sid) = @_;
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 3);
	return join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
}

sub backend {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my ($length, $body, $id) = received($client);
		next unless defined $body;

		my $out = "$length:$body";
		my $head = 'Content-Length: ' . length($out) . "\r\n\r\n";

		if (!defined $id) {
			print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n"
				. $head . $out;
			next;
		}

		$out = "Status: 200 OK\r\n" . $head . $out;
		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);
	}
}

sub received {
	my ($client) = @_;
	my $request = readn($client, 8) // return;

	if ($request !~ /^\x01/) {
		while ($request !~ /\r\n\r\n/) {
			$client->sysread($request, 4096, length $request) or return;
		}
		my ($head, $body) = split /\r\n\r\n/, $request, 2;
		my $length = $head =~ /^Content-Length: (\d+)/mi ? $1 : 0;
		while (length $body < $length) {
			$client->sysread($body, 4096, length $body) or last;
		}
		return ($length, $body);
	}

	my ($h, $params, $body) = ($request, '', '');
	while (defined $h) {
		my (undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
		my $data = readn($client, $len + $pad) // return;
		$params .= substr($data, 0, $len) if $type == 4;
		$body .= substr($data, 0, $len) if $type == 5;
		if ($type == 5 && $len == 0) {
			my ($length) = $params =~ /CONTENT_LENGTH(\d+)/;
			return ($length // 0, $body, $id);
		}
		$h = readn($client, 8);
	}
	return;
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
