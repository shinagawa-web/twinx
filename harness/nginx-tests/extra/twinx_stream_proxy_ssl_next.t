#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;
use IO::Select;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_ssl stream_return/)
	->has_daemon('openssl')->plan(16)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format l "$server_port $status [$upstream_addr] [$upstream_connect_time]";
    access_log %%TESTDIR%%/s.log l;

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    proxy_ssl on;
    proxy_ssl_trusted_certificate localhost.crt;
    proxy_ssl_name localhost;
    proxy_connect_timeout 1s;

    upstream closing {
        server 127.0.0.1:8081;
        server 127.0.0.1:8082;
    }

    upstream closing_always {
        server 127.0.0.1:8081 max_fails=0;
        server 127.0.0.1:8082 max_fails=0;
    }

    upstream wrong {
        server 127.0.0.1:8083 max_fails=0;
        server 127.0.0.1:8082 max_fails=0;
    }

    upstream first {
        server 127.0.0.1:8081 max_fails=0;
        server 127.0.0.1:8082 backup;
    }

    upstream two {
        server 127.0.0.1:8081 max_fails=0;
        server 127.0.0.1:8083 max_fails=0;
        server 127.0.0.1:8082 backup;
    }

    upstream silent {
        server 127.0.0.1:8084 max_fails=0;
        server 127.0.0.1:8082 backup;
    }

    upstream header {
        server 127.0.0.1:8081 max_fails=0;
        server 127.0.0.1:8092 backup;
    }

    server {
        listen      127.0.0.1:8080;
        proxy_pass  closing;
    }

    server {
        listen      127.0.0.1:8085;
        proxy_pass  closing_always;
    }

    server {
        listen            127.0.0.1:8086;
        proxy_pass        wrong;
        proxy_ssl_verify  on;
    }

    server {
        listen               127.0.0.1:8087;
        proxy_pass           first;
        proxy_next_upstream  off;
    }

    server {
        listen                     127.0.0.1:8088;
        proxy_pass                 two;
        proxy_ssl_verify           on;
        proxy_next_upstream_tries  2;
        error_log                  %%TESTDIR%%/two.log;
    }

    server {
        listen      127.0.0.1:8089;
        proxy_pass  silent;
        error_log   %%TESTDIR%%/silent.log info;
    }

    server {
        listen                       127.0.0.1:8090;
        proxy_pass                   silent;
        proxy_next_upstream_timeout  500ms;
    }

    server {
        listen          127.0.0.1:8091;
        proxy_pass      header;
        proxy_protocol  on;
    }

    server {
        listen      127.0.0.1:8082 ssl;
        return      good;
        access_log  off;
    }

    server {
        listen      127.0.0.1:8092 ssl proxy_protocol;
        return      $proxy_protocol_addr;
        access_log  off;
    }

    server {
        listen               127.0.0.1:8083 ssl;
        ssl_certificate_key  wrong.key;
        ssl_certificate      wrong.crt;
        return               wrong;
        access_log           off;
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

foreach my $name ('localhost', 'wrong') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run_daemon(\&tcp_daemon, port(8081), 0, "$d/seen");
$t->run_daemon(\&tcp_daemon, port(8084), 1, "$d/silent");
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));
$t->waitforsocket('127.0.0.1:' . port(8084));

is(sessions(8080), 'good good good good', 'closed at the handshake');
is(sessions(8085), 'good good good good', 'closed, max_fails=0');
is(sessions(8086), 'good good good good', 'wrong certificate');
is(sessions(8087, 1), '', 'next upstream off');
is(sessions(8088, 1), '', 'next upstream tries');
is(sessions(8089, 1), 'good', 'handshake timeout');
is(sessions(8090, 1), '', 'next upstream timeout');
is(sessions(8091, 1), '127.0.0.1', 'proxy protocol, sent again');

$t->stop();

my ($bad, $good, $wrong, $silent) = map { '127.0.0.1:' . port($_) }
	(8081, 8082, 8083, 8084);

is(tries($t, 8080, $bad), 1, 'failed server set aside');
is(tries($t, 8085, $bad), 2, 'failed server tried again');
like(logged($t, 8085), qr/^200 \[\Q$bad, $good\E\] \[-, \d\.\d+\]$/m,
	'log of two servers');
like(logged($t, 8087), qr/^502 \[\Q$bad\E\] \[-\]$/, 'log, next upstream off');
like(logged($t, 8088), qr/^502 \[\Q$bad, $wrong\E\] \[-, -\]$/,
	'log, next upstream tries');

my @lines = map { s/^.*?\*\d+ //r =~ s/127\.0\.0\.1:\d+ connected/L connected/r }
	grep { /proxy .* connected to|upstream timed out|handshak/ }
	split /\n/, $t->read_file('silent.log');
is(join('|', map { s/, .*//r } @lines),
	"proxy L connected to $good", 'error log, handshake timeout');

like($t->read_file('two.log'),
	qr/\*\d+ upstream SSL certificate verify error: \((?:\d+:)?self-signed certificate\) while SSL handshaking to upstream, .*upstream: "\Q$wrong\E"/,
	'error log, wrong certificate');

like($t->read_file('seen'), qr/^PROXY TCP4 /m, 'proxy protocol, failed server');

sub sessions {
	my ($port, $n) = @_;
	return join ' ', map {
		stream('127.0.0.1:' . port($port))->read(read_timeout => 4) // ''
	} 1 .. $n || 4;
}

sub logged {
	my ($t, $port) = @_;
	my $p = port($port);
	return join "\n", map { s/^$p //r } grep { /^$p / }
		split /\n/, $t->read_file('s.log');
}

sub tries {
	my ($t, $port, $addr) = @_;
	return scalar grep { /\Q$addr\E\b/ } split /\n/, logged($t, $port);
}

sub tcp_daemon {
	my ($port, $silent, $seen) = @_;
	my @held;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		if ($silent) {
			push @held, $client;
			next;
		}

		IO::Select->new($client)->can_read(1);
		$client->sysread(my $buf, 65536);
		open my $fh, '>>', $seen;
		print $fh ($buf // '') . "\n";
		close $fh;
		close $client;
	}
}
