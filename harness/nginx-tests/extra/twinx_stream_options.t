#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/stream stream_return stream_ssl socket_ssl/)
	->has_daemon('openssl');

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
        proxy_pass  127.0.0.1:8081;
    }

    server {
        listen      127.0.0.1:8082;
        proxy_pass  127.0.0.1:8081;
        proxy_downstream_buffer 512;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  127.0.0.1:8081;
        proxy_upstream_buffer 512;
    }

    server {
        listen      127.0.0.1:8084 proxy_protocol;
        return      "ok $proxy_protocol_addr";
    }

    server {
        listen      127.0.0.1:8085 proxy_protocol;
        return      "ok $proxy_protocol_addr";
        proxy_protocol_timeout 1s;
    }

    server {
        listen      127.0.0.1:8086 ssl;
        return      "ok";
    }

    server {
        listen      127.0.0.1:8087 ssl;
        return      "ok";
        ssl_handshake_timeout 1s;
    }

    server {
        listen      127.0.0.1:8088;
        proxy_pass  127.0.0.1:8081;
        proxy_download_rate 8000;
        proxy_downstream_buffer 512;
    }

    server {
        listen      127.0.0.1:8089;
        proxy_pass  127.0.0.1:8081;
        proxy_download_rate 8000;
        proxy_upstream_buffer 512;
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

foreach my $name ('localhost') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->run_daemon(\&echo_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

$t->plan(11);

my $data = join('', map { sprintf('%08d', $_) } 1 .. 6250);

is(echo(8080), $data, 'proxy buffers (defaults)');
is(echo(8082), $data, 'proxy_downstream_buffer');
is(echo(8083), $data, 'proxy_upstream_buffer');

cmp_ok(paced(8088), '>', 0.3, 'proxy_downstream_buffer pauses after 512 bytes');
cmp_ok(paced(8089), '>', 0.3, 'proxy_upstream_buffer pauses after 512 bytes');

is(silent(8084), undef, 'proxy_protocol_timeout (defaults) keeps open');
is(silent(8085), '', 'proxy_protocol_timeout closes');

my $s = stream('127.0.0.1:' . port(8085));
is($s->io("PROXY TCP4 192.0.2.1 192.0.2.2 1234 5678\r\n"), 'ok 192.0.2.1',
	'proxy_protocol_timeout header in time');
undef $s;

is(silent(8086), undef, 'ssl_handshake_timeout (defaults) keeps open');
is(silent(8087), '', 'ssl_handshake_timeout closes');

$s = stream(PeerAddr => '127.0.0.1:' . port(8087), SSL => 1);
is($s->read(), 'ok', 'ssl_handshake_timeout handshake in time');
undef $s;

sub echo {
	my ($port) = @_;

	my $s = stream('127.0.0.1:' . port($port));
	return $s->io($data, length => length($data));
}

sub paced {
	my ($port) = @_;

	my $data = 'x' x 4096;
	my $start = time();
	my $s = stream('127.0.0.1:' . port($port));
	my $got = $s->io($data, length => length($data));
	return $got eq $data ? time() - $start : -1;
}

sub silent {
	my ($port) = @_;

	my $s = stream('127.0.0.1:' . port($port));
	return $s->read(read_timeout => 3);
}

sub echo_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		while ($client->sysread(my $buf, 65536)) {
			my $off = 0;
			while ($off < length($buf)) {
				my $n = $client->syswrite($buf,
					length($buf) - $off, $off);
				last unless $n;
				$off += $n;
			}
		}

		close $client;
	}
}
