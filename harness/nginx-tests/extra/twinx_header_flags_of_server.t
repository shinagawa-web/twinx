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

    add_header X-Seen "$server_name:$http_x_a:$http_x_b" always;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  strict;
        include      strict.conf;
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  loose;
        include      loose.conf;
    }

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  kept;
        include      kept.conf;
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8444 ssl;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  loose;
        include      loose.conf;
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8444 ssl;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  kept;
        include      kept.conf;
    }

    server {
        listen       127.0.0.1:8081;
        listen       127.0.0.1:8444 ssl;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  strict;
        include      strict.conf;
    }

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.1:8445 ssl;
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  strict;
        include      strict.conf;
    }

    server {
        listen       127.0.0.1:8082 default_server;
        listen       127.0.0.1:8445 ssl default_server;
        listen       127.0.0.1:%%PORT_8982_UDP%% quic default_server;
        server_name  loose;
        include      loose.conf;
    }

    server {
        listen       127.0.0.1:8082;
        listen       127.0.0.1:8445 ssl;
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  kept;
        include      kept.conf;
    }

    server {
        listen       127.0.0.1:8083;
        listen       127.0.0.1:8446 ssl;
        listen       127.0.0.1:%%PORT_8983_UDP%% quic;
        server_name  kept;
        include      kept.conf;
    }

    server {
        listen       127.0.0.1:8083;
        listen       127.0.0.1:8446 ssl;
        listen       127.0.0.1:%%PORT_8983_UDP%% quic;
        server_name  loose;
        include      loose.conf;
    }

    server {
        listen       127.0.0.1:8083 default_server;
        listen       127.0.0.1:8446 ssl default_server;
        listen       127.0.0.1:%%PORT_8983_UDP%% quic default_server;
        server_name  strict;
        include      strict.conf;
    }
}

EOF

$t->write_file('strict.conf', 'return 204;');
$t->write_file('loose.conf', 'underscores_in_headers on; return 204;');
$t->write_file('kept.conf', 'ignore_invalid_headers off; return 204;');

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

$t->plan(4 * 37)->run();

my @names = qw/strict loose kept/;
my @defaults = qw/strict loose loose strict/;

for my $i (0 .. 3) {
	my $default = $defaults[$i];

	for my $name (@names) {
		my $text = "server $name, default $default, $i";

		is(h1($i, undef, '/', $name), seen($default, $name), "h1 $text");
		is(h1($i, undef, "http://$name/", 'strict'), seen($name, $name),
			"h1 absolute $text");
		is(h1($i, $name, '/', $name), seen($name, $name), "sni $text");
		is(h1($i, $name, '/', 'strict'), seen($name, 'strict'),
			"sni and strict host $text");

		is(h2($i, undef, authority($name)), seen($name, $name), "h2 $text");
		is(h2($i, undef, host($name)), seen($default, $name),
			"h2 host $text");
		is(h2($i, $name, host('strict')), seen($name, 'strict'),
			"h2 sni and strict host $text");

		is(h3($i, $name, authority('strict')), seen($name, 'strict'),
			"h3 sni and strict authority $text");
		is(h3($i, 'strict', authority($name)), "$name\::",
			"h3 strict sni and authority $text");
		is(h3($i, 'strict', [':authority', $name], ['x-c', 3], ['x_a', 1],
			['x_b', 2]), seen($name, $name),
			"h3 strict sni and field after authority $text");
		is(h3($i, $name, [':authority', 'strict'], ['cookie', 'a=b'],
			['x_a', 1], ['x_b', 2]), seen('strict', 'strict'),
			"h3 sni and cookie after strict authority $text");
		is(h3($i, $name, host('loose')), seen($name, 'loose'),
			"h3 sni and loose host $text");
	}

	is(h1($i, 'unknown', '/', 'unknown'), seen($default, $default),
		"unknown name, default $default, $i");
}

sub seen {
	my ($before, $after) = @_;
	return join ':', $after, $before eq 'strict' ? '' : 1,
		$after eq 'strict' ? '' : 2;
}

sub authority {
	return ([':authority', $_[0]], ['x_a', 1], ['x_b', 2]);
}

sub host {
	return (['x_a', 1], ['host', $_[0]], ['x_b', 2]);
}

sub h1 {
	my ($i, $sni, $uri, $host) = @_;
	my $port = port(($sni ? 8443 : 8080) + $i);
	my @ssl = $sni ? (SSL => 1, SSL_hostname => $sni) : ();
	my $r = http(<<EOF, PeerAddr => "127.0.0.1:$port", @ssl);
GET $uri HTTP/1.1
X_A: 1
Host: $host
X_B: 2
Connection: close

EOF
	return ($r // '') =~ /^X-Seen: (.*?)\x0d?$/m ? $1 : 'none';
}

sub stream {
	my ($s, $mode, @headers) = @_;
	my $sid = $s->new_stream({ headers => [
		map { { name => $_->[0], value => $_->[1], mode => $mode } }
		[':method', 'GET'], [':scheme', 'http'], [':path', '/'], @headers
	]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}{'x-seen'} // 'none';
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
