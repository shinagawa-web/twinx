#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 200 "pid=$pid.";
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% ssl;
        server_name  tcp;

        ssl_protocols TLSv1.2;
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  quic;

        ssl_protocols TLSv1.2;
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

port(8980, socket => 1)->close();
$t->plan(6)->run();

my $tcp = IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port(8080));
my $pid = over_tcp();
ok($pid, 'request on an open connection');

IO::Select->new(probe('tcp')->{socket})->can_read(5);
is(over_tcp(), $pid, 'connection open after a name of a TCP server');
is(over_h3(), $pid, 'next HTTP/3 request after a name of a TCP server');

is(refusal('quic'), 0x100 + 70, 'handshake without TLSv1.3 refused');
is(over_tcp(), $pid, 'connection open after a refused handshake');
is(over_h3(), $pid, 'next HTTP/3 request after a refused handshake');

sub probe {
	return Test::Nginx::HTTP3->new(8980, sni => shift, probe => 1);
}

sub refusal {
	my $frames = probe(@_)->read(all => [{ type => 'CONNECTION_CLOSE' }]);
	my ($frame) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
	return $frame->{error};
}

sub over_tcp {
	local $SIG{PIPE} = 'IGNORE';
	$tcp->syswrite("GET / HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a");
	my $got = '';
	while ($got !~ /pid=\d+\./ && IO::Select->new($tcp)->can_read(5)) {
		$tcp->sysread($got, 4096, length $got) or last;
	}
	return $got =~ /pid=(\d+)\./ ? $1 : '';
}

sub over_h3 {
	my $s = Test::Nginx::HTTP3->new(8980) or return '';
	my $sid = $s->new_stream();
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
	return $body =~ /pid=(\d+)\./ ? $1 : '';
}
