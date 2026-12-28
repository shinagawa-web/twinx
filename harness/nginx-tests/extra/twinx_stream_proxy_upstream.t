#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;
use Socket qw/ inet_aton /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_return stream_ssl/)
	->has_daemon('openssl')->plan(8);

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

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen      127.0.0.1:8080;
        proxy_pass  127.0.0.1:8090;
        proxy_socket_keepalive on;
    }

    server {
        listen      127.0.0.1:8082;
        proxy_pass  127.0.0.1:8090;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  127.0.0.1:8081;
        proxy_ssl   on;
        proxy_ssl_protocols TLSv1.2;
        proxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
    }

    server {
        listen      127.0.0.1:8084;
        proxy_pass  127.0.0.1:8085;
        proxy_ssl   on;
        proxy_ssl_protocols TLSv1.2;
        proxy_ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;
    }

    server {
        listen      127.0.0.1:8086;
        proxy_pass  127.0.0.1:8081;
        proxy_ssl   on;
        proxy_ssl_protocols TLSv1.3;
    }

    server {
        listen      127.0.0.1:8087;
        proxy_pass  127.0.0.1:8081;
        proxy_ssl   on;
    }

    server {
        listen      127.0.0.1:8089;
        proxy_pass  127.0.0.1:8088;
        proxy_ssl   on;
        proxy_ssl_protocols TLSv1.2;
    }

    server {
        listen      127.0.0.1:8091;
        proxy_pass  127.0.0.1:8088;
        proxy_ssl   on;
    }

    server {
        listen      127.0.0.1:8081 ssl;
        listen      127.0.0.1:8085 ssl;
        ssl_protocols TLSv1.2 TLSv1.3;
        return      "$ssl_protocol $ssl_cipher";
    }

    server {
        listen      127.0.0.1:8088 ssl;
        ssl_protocols TLSv1.3;
        return      "$ssl_protocol";
    }
}

EOF

$t->run_daemon(\&keepalive_daemon, port(8090));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8090));

is(get(8080), 'ka=1', 'proxy_socket_keepalive on');
is(get(8082), 'ka=0', 'proxy_socket_keepalive default off');

is(get(8083), 'TLSv1.2 ECDHE-RSA-AES128-GCM-SHA256',
	'proxy_ssl_ciphers, AES128');
is(get(8084), 'TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384',
	'proxy_ssl_ciphers, AES256');
like(get(8086), qr/^TLSv1\.3 /, 'proxy_ssl_protocols TLSv1.3');
like(get(8087), qr/^TLSv1\.3 /, 'proxy_ssl_protocols default');
is(get(8089), '', 'proxy_ssl_protocols, no protocol in common');
is(get(8091), 'TLSv1.3', 'proxy_ssl_protocols default, one protocol server');

sub get {
	my ($port) = @_;

	my $s = stream('127.0.0.1:' . port($port));
	my $r = $s->read(read_timeout => 3);
	return defined $r ? $r : 'no answer';
}

sub keepalive_timer {
	my ($peer, $local) = @_;
	my $hex = sub {
		my ($host, $port) = @_;
		sprintf('%08X:%04X', unpack('V', inet_aton($host)), $port);
	};
	my ($from, $to) = ($hex->(@$peer), $hex->(@$local));
	open my $fh, '<', '/proc/net/tcp' or return 0;
	while (<$fh>) {
		my @f = split;
		next unless @f > 5 && $f[1] eq $from && $f[2] eq $to;
		my ($tr) = split /:/, $f[5];
		return $tr eq '02' ? 1 : 0;
	}
	return 0;
}

sub keepalive_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		select undef, undef, undef, 0.3;

		my $ka = keepalive_timer(
			[ $client->peerhost(), $client->peerport() ],
			[ $client->sockhost(), $client->sockport() ]);

		print $client "ka=$ka";
		close $client;
	}
}
