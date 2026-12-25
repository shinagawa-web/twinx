#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl http_v2 rewrite sni socket_ssl_alpn/)
	->has_daemon('openssl')->plan(10);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    http2 on;

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  first;

        client_header_timeout 2s;
        http2_max_concurrent_streams 11;

        location / {
            return 200;
        }
    }

    server {
        listen       127.0.0.1:8443 ssl;
        server_name  second;

        client_header_timeout 30s;
        http2_max_concurrent_streams 7;
        keepalive_requests 2;
        keepalive_timeout 1s;
        large_client_header_buffers 2 512;

        location / {
            return 200;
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
	or die "Can't create certificate: $!\n";

$t->run();

is(streams('first'), 11, 'concurrent streams - default server');
is(streams('second'), 7, 'concurrent streams - server of SNI');

is(requests('first'), '200 200', 'keepalive_requests - default server');
is(requests('second'), '200 200 GOAWAY', 'keepalive_requests - server of SNI');

is(long_header('first'), 200, 'long header - default server');
isnt(long_header('second'), 200, 'long header - server of SNI');

is(closed('first', 1, 2), 'open', 'keepalive_timeout - default server');
is(closed('second', 1, 3), 'closed', 'keepalive_timeout - server of SNI');

is(closed('first', 0, 5), 'closed', 'no request - default server');
is(closed('second', 0, 5), 'closed', 'no request - server of SNI');

sub connected {
	my ($name, %extra) = @_;
	my $socket = http('', start => 1, SSL => 1, SSL_hostname => $name,
		SSL_alpn_protocols => ['h2']);
	return Test::Nginx::HTTP2->new(undef, socket => $socket, %extra);
}

sub streams {
	my ($name) = @_;
	my $s = connected($name, pure => 1);
	my $frames = $s->read(all => [{ type => 'SETTINGS' }]);
	my ($frame) = grep { $_->{type} eq 'SETTINGS' } @$frames;
	return $frame->{3};
}

sub requests {
	my ($name) = @_;
	my $s = connected($name);
	my @seen;
	for (1 .. 2) {
		my $sid = $s->new_stream({ host => $name });
		push @seen, @{ $s->read(all => [{ sid => $sid, fin => 1 }]) };
	}
	push @seen, @{ $s->read(all => [{ type => 'GOAWAY' }], wait => 0.5) };
	return join ' ', (map { $_->{headers}{':status'} }
		grep { $_->{type} eq 'HEADERS' } @seen),
		(map { $_->{type} } grep { $_->{type} eq 'GOAWAY' } @seen);
}

sub long_header {
	my ($name) = @_;
	my $s = connected($name);
	my $sid = $s->new_stream({ headers => [
		{ name => ':method', value => 'GET', mode => 0 },
		{ name => ':scheme', value => 'https', mode => 0 },
		{ name => ':path', value => '/', mode => 0 },
		{ name => ':authority', value => $name, mode => 1 },
		{ name => 'x-long', value => 'x' x 700, mode => 2 }]});
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame ? $frame->{headers}{':status'} : 'none';
}

sub closed {
	my ($name, $requests, $wait) = @_;
	my $s = connected($name);
	for (1 .. $requests) {
		my $sid = $s->new_stream({ host => $name });
		$s->read(all => [{ sid => $sid, fin => 1 }]);
	}
	my $frames = $s->read(all => [{ type => 'GOAWAY' }], wait => $wait);
	return (grep { $_->{type} eq 'GOAWAY' } @$frames) ? 'closed' : 'open';
}
