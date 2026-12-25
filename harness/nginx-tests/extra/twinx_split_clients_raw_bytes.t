#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http rewrite split_clients stream stream_return/)
	->has(qw/stream_split_clients/);

my $shares = join ' ', map { "2% v$_;" } 1 .. 50;

$t->write_file_expand('nginx.conf', <<"EOC");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    split_clients "\${binary_remote_addr}x" \$addr { $shares }
    split_clients \$http_x \$header { $shares }
    split_clients \$request_uri \$raw { $shares }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 "\$addr \$header \$raw";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    split_clients "\${binary_remote_addr}x" \$addr { $shares }

    server {
        listen  127.0.0.1:8081;
        return  \$addr;
    }
}

EOC

my @addrs = qw/ 127.0.0.1 127.200.1.1 127.129.3.4 127.1.255.254 /;
my @values = ("abc", "caf\xc3\xa9", "caf\xe9", "a\xffb", "\x80\xfe\xc3");

$t->run()->plan(2 * @addrs + 2 * @values);

is(get($_, '/', 'a', 0), variant(packed($_) . 'x'), "http, address $_")
	for @addrs;

is(get('127.0.0.1', '/', $_, 1), variant($_), 'http, header ' . shown($_))
	for @values;

is(get('127.0.0.1', "/$_", 'a', 2), variant("/$_"), 'http, uri ' . shown($_))
	for @values;

is(stream(LocalAddr => $_, PeerAddr => '127.0.0.1:' . port(8081))->read(),
	variant(packed($_) . 'x'), "stream, address $_") for @addrs;

sub get {
	my ($addr, $uri, $header, $n) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => $addr,
		PeerAddr => '127.0.0.1:' . port(8080)
	) or die "Can't connect from $addr: $!\n";
	my $r = http("GET $uri HTTP/1.0\r\nHost: localhost\r\nX: $header\r\n\r\n",
		socket => $s);
	return $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s ? (split / /, $1)[$n] : $r;
}

sub packed {
	return pack 'C4', split /\./, shift;
}

sub shown {
	return join '', map { /[a-z]/ ? $_ : sprintf '\\x%02x', ord } split //, shift;
}

sub variant {
	my ($s) = @_;
	my $h = length $s;

	while (length $s >= 4) {
		my $k = mul(unpack('V', substr($s, 0, 4, '')));
		$h = mul($h) ^ mul($k ^ $k >> 24);
	}

	$h = mul($h ^ unpack('V', $s . "\0" x (4 - length $s))) if length $s;
	$h = mul($h ^ $h >> 13);
	$h ^= $h >> 15;

	return 'v' . (grep { $h < int($_ * 200 * 0xffffffff / 10000) } 1 .. 50)[0];
}

sub mul {
	my ($x) = @_;
	use integer;
	return ($x * 0x5bd1e995) & 0xffffffff;
}
