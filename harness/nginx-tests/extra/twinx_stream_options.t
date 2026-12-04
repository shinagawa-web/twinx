#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the stream options of
# #766 (group B of #724, plan #736). Each directive is set in a stream server
# of its own, next to a server with the defaults to compare with. The same
# file runs on nginx and on twinx, and each answer must be what nginx gives.
# proxy_downstream_buffer and proxy_upstream_buffer (the old names of
# proxy_buffer_size) change nothing a client sees: their rows show that data
# much larger than the buffer comes back whole through an echoing backend,
# as it does with the defaults. proxy_protocol_timeout and
# ssl_handshake_timeout close a connection that sends nothing within the
# time set, where the defaults (30s and 60s) keep it open; a client that
# sends in time still gets the answer.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

###############################################################################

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

$t->plan(9);

###############################################################################

# the buffers: 50000 bytes through a 512-byte buffer come back whole

my $data = join('', map { sprintf('%08d', $_) } 1 .. 6250);

is(echo(8080), $data, 'proxy buffers (defaults)');
is(echo(8082), $data, 'proxy_downstream_buffer');
is(echo(8083), $data, 'proxy_upstream_buffer');

# proxy_protocol_timeout: a client that sends nothing is closed within it

is(silent(8084), undef, 'proxy_protocol_timeout (defaults) keeps open');
is(silent(8085), '', 'proxy_protocol_timeout closes');

my $s = stream('127.0.0.1:' . port(8085));
is($s->io("PROXY TCP4 192.0.2.1 192.0.2.2 1234 5678\r\n"), 'ok 192.0.2.1',
	'proxy_protocol_timeout header in time');
undef $s;

# ssl_handshake_timeout: a client that starts no handshake is closed within it

is(silent(8086), undef, 'ssl_handshake_timeout (defaults) keeps open');
is(silent(8087), '', 'ssl_handshake_timeout closes');

$s = stream(PeerAddr => '127.0.0.1:' . port(8087), SSL => 1);
is($s->read(), 'ok', 'ssl_handshake_timeout handshake in time');
undef $s;

###############################################################################

# sends the data through the server on the port and returns what comes back

sub echo {
	my ($port) = @_;

	my $s = stream('127.0.0.1:' . port($port));
	return $s->io($data, length => length($data));
}

# connects, sends nothing and reads for 3 seconds: '' when the server
# closed the connection, undef when it is still open

sub silent {
	my ($port) = @_;

	my $s = stream('127.0.0.1:' . port($port));
	return $s->read(read_timeout => 3);
}

###############################################################################

# echoes back all it reads, one connection at a time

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

###############################################################################
