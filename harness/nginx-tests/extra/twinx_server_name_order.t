#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @cases = (
	['dup.example', 's1', 'the same name'],
	['exact.wild.example', 's3', 'a later exact name before a wildcard'],
	['a.wild.example', 's2', 'a wildcard'],
	['wild.example', 's2', 'the bare name of a wildcard'],
	['.wild.example', 's2', 'nothing before the dot of a wildcard'],
	['a.deep.wild.example', 's3', 'a later longer wildcard'],
	['plain.example', 's1', 'an exact name before a dotted one'],
	['a.plain.example', 's3', 'a dotted name ignored as a whole'],
	['dot.example', 's1', 'a dotted name before an exact one'],
	['a.dot.example', 's1', 'a wildcard of a dotted name'],
	['a.star.example', 's1', 'a star before a dotted name'],
	['star.example', 's3', 'a bare name taken by an ignored one'],
	['www.tail.com', 's1', 'the same trailing wildcard'],
	['xa.re', 's1', 'an earlier regex before the default'],
	['y.re', 's2', 'a regex of a middle server'],
	['z.re', 's3', 'a regex of the default server'],
	['none.example', 's3', 'no name'],
);

my $t = Test::Nginx->new()
	->has(qw/http stream stream_return stream_ssl stream_ssl_preread rewrite/)
	->has(qw/socket_ssl_sni/)->has_daemon('openssl')
	->plan(3 * @cases - 1);

my @names = (
	'dup.example plain.example .dot.example *.star.example www.tail.*'
		. ' ~^x\w\.re$',
	'.wild.example .plain.example dot.example .star.example www.tail.*'
		. ' ~^xa ~^y',
	'dup.example exact.wild.example *.deep.wild.example ~^x ~^y ~^z',
	'star.example ~^z',
);

sub servers {
	my ($listen, $return) = @_;
	my $n = 0;
	return join "\n", map {
		$n++;
		my $default = $n == 3 ? ' default_server' : '';
		"server { listen $listen$default; server_name $_;"
			. " return ${return}s$n; }"
	} @names;
}

my $http = servers('127.0.0.1:8080', '200 ');
my $preread = servers('127.0.0.1:8081', '');
$preread =~ s/server_name/ssl_preread on; server_name/g;
my $tls = servers('127.0.0.1:8443 ssl', '');

$t->write_file_expand('nginx.conf', <<"EOC");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$http
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

$preread
$tls
}

EOC

$t->write_file('openssl.conf', <<EOC);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOC

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->run();

for (@cases) {
	my ($name, $server, $text) = @$_;

	like(http("GET / HTTP/1.0\nHost: $name\n\n"), qr/\n$server$/,
		"http - $text");
	is(preread($name), $server, "preread - $text");
	is(tls($name), $server, "tls - $text") unless $name =~ /^\./;
}

sub preread {
	my ($name) = @_;

	my $sni = pack('nCn/a*', length($name) + 3, 0, $name);
	my $extensions = pack('n/a*', pack('nn/a*', 0, $sni));
	my $hello = pack('n', 0x0303) . 'r' x 32 . pack('C', 0)
		. pack('nn', 2, 0x002f) . pack('CC', 1, 0) . $extensions;
	my $record = pack('CCn/a*', 1, 0, $hello);

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8081)
	)
		or die "Can't connect: $!\n";

	$s->syswrite(pack('Cnn/a*', 22, 0x0301, $record));
	return answer($s);
}

sub tls {
	my ($name) = @_;

	my $s = IO::Socket::SSL->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8443),
		SSL_hostname => $name,
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE()
	)
		or return "no connection: $!";

	return answer($s);
}

sub answer {
	my ($s) = @_;
	my $all = '';

	while ($s->can('pending') && $s->pending()
		|| IO::Select->new($s)->can_read(3))
	{
		last unless $s->sysread(my $buf, 1024);
		$all .= $buf;
	}

	return $all;
}
