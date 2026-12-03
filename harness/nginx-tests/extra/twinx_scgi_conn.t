#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the SCGI connection and
# timeout directives of #743 (group B of #724, plan #736). An SCGI responder
# written here reads the netstring headers and the body, and answers with the
# address it sees the connection come from, whether nginx's socket has a
# keepalive timer, and the length of the body it read; a second one waits two
# seconds before it answers; a third accepts connections and never reads nor
# answers; a fourth never accepts, with its listen queue full, so a connect to
# it does not finish. scgi_bind changes the address the responder sees,
# scgi_socket_keepalive gives nginx's socket a keepalive timer, the three
# timeouts end a request with 504, and scgi_next_upstream,
# scgi_next_upstream_tries and scgi_next_upstream_timeout decide whether the
# next server is tried (the servers tried are in $upstream_addr).
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Socket qw/ inet_aton /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => '127.0.0.2 local address required')
	unless defined IO::Socket::INET->new(LocalAddr => '127.0.0.2');

my $t = Test::Nginx->new()->has(qw/http scgi/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 16m;
    client_body_buffer_size 16m;

    add_header X-Addr $upstream_addr always;

    # 8081 answers, 8082 holds connections and never answers, 8083 and 8084
    # have no listener (refused), 8085 answers after two seconds, 8086 has a
    # full listen queue;
    # each location has upstreams of its own: a server that failed is not
    # tried again in its upstream for a while

    upstream tries2 {
        server 127.0.0.1:8083;
        server 127.0.0.1:8084;
        server 127.0.0.1:8081;
    }

    upstream tries3 {
        server 127.0.0.1:8083;
        server 127.0.0.1:8084;
        server 127.0.0.1:8081;
    }

    upstream tries0 {
        server 127.0.0.1:8083;
        server 127.0.0.1:8084;
        server 127.0.0.1:8081;
    }

    upstream next_off {
        server 127.0.0.1:8083;
        server 127.0.0.1:8084;
        server 127.0.0.1:8081;
    }

    upstream next_error {
        server 127.0.0.1:8082;
        server 127.0.0.1:8081;
    }

    upstream next_default {
        server 127.0.0.1:8082;
        server 127.0.0.1:8081;
    }

    upstream timeout {
        server 127.0.0.1:8082;
        server 127.0.0.1:8081;
    }

    upstream notimeout {
        server 127.0.0.1:8082;
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain {
            scgi_pass 127.0.0.1:8081;
        }

        location /bind {
            scgi_pass 127.0.0.1:8081;
            scgi_bind 127.0.0.2;
        }

        location /bind_var {
            scgi_pass 127.0.0.1:8081;
            scgi_bind $arg_a;
        }

        location /server_bind {
            scgi_bind 127.0.0.2;

            location /server_bind/inherited {
                scgi_pass 127.0.0.1:8081;
            }

            location /server_bind/off {
                scgi_pass 127.0.0.1:8081;
                scgi_bind off;
            }
        }

        location /keepalive {
            scgi_pass 127.0.0.1:8081;
            scgi_socket_keepalive on;
        }

        location /connect {
            scgi_pass 127.0.0.1:8086;
            scgi_connect_timeout 1s;
        }

        location /read {
            scgi_pass 127.0.0.1:8085;
            scgi_read_timeout 1s;
        }

        location /slow {
            scgi_pass 127.0.0.1:8085;
        }

        location /send {
            scgi_pass 127.0.0.1:8082;
            scgi_send_timeout 500ms;
        }

        location /send_read {
            scgi_pass 127.0.0.1:8081;
            scgi_send_timeout 500ms;
        }

        location /tries2 {
            scgi_pass tries2;
            scgi_next_upstream_tries 2;
        }

        location /tries3 {
            scgi_pass tries3;
            scgi_next_upstream_tries 3;
        }

        location /tries0 {
            scgi_pass tries0;
        }

        location /next_off {
            scgi_pass next_off;
            scgi_next_upstream off;
        }

        location /next_error {
            scgi_pass next_error;
            scgi_read_timeout 500ms;
            scgi_next_upstream error;
        }

        location /next_default {
            scgi_pass next_default;
            scgi_read_timeout 500ms;
        }

        location /notimeout {
            scgi_pass notimeout;
            scgi_read_timeout 500ms;
        }

        location /timeout {
            scgi_pass timeout;
            scgi_read_timeout 500ms;
            scgi_next_upstream_timeout 200ms;
        }
    }
}

EOF

$t->run_daemon(\&scgi_daemon, port(8081), 'answer');
$t->run_daemon(\&scgi_daemon, port(8082), 'hold');
$t->run_daemon(\&scgi_daemon, port(8085), 'slow');
$t->run_daemon(\&full_queue_daemon, port(8086), $t->testdir());
$t->plan(20)->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082, 8085;
for (1 .. 50) {
	last if -e $t->testdir() . '/full';
	select undef, undef, undef, 0.1;
}

###############################################################################

my $p8081 = '127.0.0.1:' . port(8081);
my $p8082 = '127.0.0.1:' . port(8082);
my $p8083 = '127.0.0.1:' . port(8083);
my $p8084 = '127.0.0.1:' . port(8084);

# scgi_bind

like(http_get('/plain'), qr/ 200 .*peer:127\.0\.0\.1 /s, 'no bind');
like(http_get('/bind'), qr/ 200 .*peer:127\.0\.0\.2 /s, 'bind');
like(http_get('/bind_var?a=127.0.0.2'), qr/ 200 .*peer:127\.0\.0\.2 /s,
	'bind to a variable');
like(http_get('/server_bind/inherited'), qr/ 200 .*peer:127\.0\.0\.2 /s,
	'bind inherited');
like(http_get('/server_bind/off'), qr/ 200 .*peer:127\.0\.0\.1 /s,
	'bind off');

# scgi_socket_keepalive

like(http_get('/plain'), qr/ 200 .* ka:0 /s, 'no socket keepalive');
like(http_get('/keepalive'), qr/ 200 .* ka:1 /s, 'socket keepalive');

# scgi_connect_timeout and scgi_read_timeout

like(http_get('/connect'), qr/ 504 /, 'connect timeout');
like(http_get('/read'), qr/ 504 /, 'read timeout');
like(http_get('/slow'), qr/ 200 .*peer:127\.0\.0\.1 /s, 'no read timeout');

# scgi_send_timeout: an 8m body fills the buffers of a backend which does
# not read it, and one which reads it gets it whole

like(post('/send'), qr/ 504 /, 'send timeout');
like(post('/send_read'), qr/ 200 .*body:8000000\n/s, 'send timeout, read');

# scgi_next_upstream_tries

like(http_get('/tries2'), qr/ 502 .*X-Addr: \Q$p8083, $p8084\E\x0d/s,
	'two tries');
like(http_get('/tries3'),
	qr/ 200 .*X-Addr: \Q$p8083, $p8084, $p8081\E\x0d/s, 'three tries');
like(http_get('/tries0'),
	qr/ 200 .*X-Addr: \Q$p8083, $p8084, $p8081\E\x0d/s, 'no limit');

# scgi_next_upstream

like(http_get('/next_off'), qr/ 502 .*X-Addr: \Q$p8083\E\x0d/s,
	'next upstream off');
like(http_get('/next_error'), qr/ 504 .*X-Addr: \Q$p8082\E\x0d/s,
	'next upstream error, not timeout');
like(http_get('/next_default'),
	qr/ 200 .*X-Addr: \Q$p8082, $p8081\E\x0d/s, 'next upstream default');

# scgi_next_upstream_timeout

like(http_get('/timeout'), qr/ 504 .*X-Addr: \Q$p8082\E\x0d/s,
	'next upstream timeout');
like(http_get('/notimeout'),
	qr/ 200 .*X-Addr: \Q$p8082, $p8081\E\x0d/s, 'no next upstream timeout');

###############################################################################

sub post {
	my ($uri) = @_;
	my $len = 8000000;
	return http(<<EOF . ('x' x $len), timeout => 10);
POST $uri HTTP/1.0
Host: localhost
Content-Length: $len

EOF
}

###############################################################################

# whether the connection from $peer to $local has a keepalive timer (2) in
# /proc/net/tcp; the addresses are written there as hex numbers in the host's
# byte order and the ports in hex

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

# 'answer': read the netstring of headers and the body, and answer with the
# address of the connection, its keepalive timer and the length of the body;
# 'slow': the same after two seconds; 'hold': accept connections and keep
# them open, reading and answering nothing

sub scgi_daemon {
	my ($port, $mode) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	my @held;

	while (my $client = $server->accept()) {
		if ($mode eq 'hold') {
			push @held, $client;
			next;
		}

		if (fork() != 0) {
			close $client;
			next;
		}

		my $len = '';
		while (1) {
			my $c = readn($client, 1);
			exit 0 unless defined $c;
			last if $c eq ':';
			$len .= $c;
		}

		my $headers = readn($client, $len + 1);
		exit 0 unless defined $headers;
		my %h = split /\x00/, substr($headers, 0, $len);
		my $body = $h{CONTENT_LENGTH} || 0;
		exit 0 if $body && !defined readn($client, $body);

		sleep 2 if $mode eq 'slow';

		my $ka = keepalive_timer(
			[ $client->peerhost(), $client->peerport() ],
			[ $client->sockhost(), $client->sockport() ]);

		print $client "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
			. 'peer:' . $client->peerhost() . " ka:$ka body:$body\n";

		close $client;
		exit 0;
	}
}

# a listener that never accepts, with its queue filled by its own connects:
# the kernel then drops new SYNs, so a connect to it does not finish

sub full_queue_daemon {
	my ($port, $dir) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 1,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my @fill = map {
		IO::Socket::INET->new(
			Proto => 'tcp',
			PeerAddr => "127.0.0.1:$port",
			Blocking => 0
		)
	} 1 .. 4;

	select undef, undef, undef, 0.5;

	open my $fh, '>', "$dir/full" or die "Can't create $dir/full: $!\n";
	close $fh;

	sleep 1000 while 1;
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}

###############################################################################
