#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl http_v2 http_v3 rewrite cryptx sni socket_ssl_sni/)
	->has(qw/socket_ssl_alpn/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    http2 on;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  on;
        merge_slashes on;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  off;
        merge_slashes off;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8444 ssl;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  off;
        merge_slashes off;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8444 ssl;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  on;
        merge_slashes on;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.1:8445 ssl;
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  on;
        merge_slashes on;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8082 default_server;
        listen       127.0.0.1:8445 ssl default_server;
        listen       127.0.0.1:%%PORT_8982_UDP%% quic default_server;
        server_name  off;
        merge_slashes off;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8083;
        listen       127.0.0.1:8446 ssl;
        listen       127.0.0.1:%%PORT_8983_UDP%% quic;
        server_name  off;
        merge_slashes off;
        return       200 $uri;
    }

    server {
        listen       127.0.0.1:8083 default_server;
        listen       127.0.0.1:8446 ssl default_server;
        listen       127.0.0.1:%%PORT_8983_UDP%% quic default_server;
        server_name  on;
        merge_slashes on;
        return       200 $uri;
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

$t->plan(4 * 2 * 2 * 10)->run();

my @defaults = qw/on off off on/;

for my $i (0 .. 3) {
	my $default = $defaults[$i];

	for my $name (qw/on off/) {
		my $other = $name eq 'on' ? 'off' : 'on';

		for my $uri (qw{//admin/x /a//b}) {
			my $text = "$uri, server $name, default $default, $i";
			my $path = [':path', $uri];
			my $authority = [':authority', $name];

			is(h1($i, undef, $uri, $name), seen($default, $uri),
				"h1 $text");
			is(h1($i, undef, "http://$name$uri", $name),
				seen($default, $uri), "h1 absolute $text");
			is(h1($i, $name, $uri, $other), seen($name, $uri),
				"sni $text");
			is(h1($i, $name, "http://$other$uri", $other),
				seen($name, $uri), "sni absolute $text");

			is(h2($i, undef, $authority, $path), seen($name, $uri),
				"h2 authority before path $text");
			is(h2($i, undef, $path, $authority),
				seen($default, $uri), "h2 authority after path $text");
			is(h2($i, $other, $authority, $path), seen($name, $uri),
				"h2 sni authority before path $text");
			is(h2($i, $other, $path, $authority), seen($other, $uri),
				"h2 sni authority after path $text");

			is(h3($i, $name, [':authority', $other], $path),
				seen($name, $uri), "h3 authority before path $text");
			is(h3($i, $name, $path, [':authority', $other]),
				seen($name, $uri), "h3 authority after path $text");
		}
	}
}

sub seen {
	my ($merges, $uri) = @_;
	$uri =~ s{//}{/}g if $merges eq 'on';
	return $uri;
}

sub h1 {
	my ($i, $sni, $uri, $host) = @_;
	my $port = port(($sni ? 8443 : 8080) + $i);
	my @ssl = $sni ? (SSL => 1, SSL_hostname => $sni) : ();
	my $r = http(<<EOF, PeerAddr => "127.0.0.1:$port", @ssl);
GET $uri HTTP/1.1
Host: $host
Connection: close

EOF
	return ($r // '') =~ /\x0d?\n\x0d?\n(.*)/s ? $1 : 'none';
}

sub stream {
	my ($s, $mode, @headers) = @_;
	my $sid = $s->new_stream({ headers => [
		map { { name => $_->[0], value => $_->[1], mode => $mode } }
		[':method', 'GET'], [':scheme', 'http'], @headers
	]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	return join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames;
}

sub h2 {
	my ($i, $sni, @headers) = @_;
	return stream(Test::Nginx::HTTP2->new(port(8080 + $i)), 2, @headers)
		if !$sni;
	my $socket = IO::Socket::SSL->new(
		PeerAddr => '127.0.0.1:' . port(8443 + $i),
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE(),
		SSL_alpn_protocols => ['h2'],
		SSL_hostname => $sni
	) or return 'not connected';
	return stream(Test::Nginx::HTTP2->new(undef, socket => $socket), 2,
		@headers);
}

sub h3 {
	my ($i, $sni, @headers) = @_;
	return stream(Test::Nginx::HTTP3->new(8980 + $i, sni => $sni), 4,
		@headers);
}
