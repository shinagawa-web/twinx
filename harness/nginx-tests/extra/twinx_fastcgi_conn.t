#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Socket qw/ inet_aton /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => '127.0.0.2 local address required')
	unless defined IO::Socket::INET->new(LocalAddr => '127.0.0.2');

my $t = Test::Nginx->new()->has(qw/http fastcgi/)->plan(16)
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

    # 8083 and 8084 have no listener: a connection to them is refused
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

    # 8082 never answers: the read timeout sends the request to the next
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
            fastcgi_pass 127.0.0.1:8081;
        }

        location /bind {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_bind 127.0.0.2;
        }

        location /bind_var {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_bind $arg_a;
        }

        location /server_bind {
            fastcgi_bind 127.0.0.2;

            location /server_bind/inherited {
                fastcgi_pass 127.0.0.1:8081;
            }

            location /server_bind/off {
                fastcgi_pass 127.0.0.1:8081;
                fastcgi_bind off;
            }
        }

        location /tries2 {
            fastcgi_pass tries2;
            fastcgi_next_upstream_tries 2;
        }

        location /tries3 {
            fastcgi_pass tries3;
            fastcgi_next_upstream_tries 3;
        }

        location /tries0 {
            fastcgi_pass tries0;
        }

        location /timeout {
            fastcgi_pass timeout;
            fastcgi_read_timeout 500ms;
            fastcgi_next_upstream_timeout 200ms;
        }

        location /notimeout {
            fastcgi_pass notimeout;
            fastcgi_read_timeout 500ms;
        }

        location /send {
            fastcgi_pass 127.0.0.1:8082;
            fastcgi_send_timeout 500ms;
        }

        location /send_read {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_send_timeout 500ms;
        }

        location /lowat {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_send_lowat 1k;
        }

        location /keepalive {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_socket_keepalive on;

            location /keepalive/off {
                fastcgi_pass 127.0.0.1:8081;
                fastcgi_socket_keepalive off;
            }
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081), 'answer');
$t->run_daemon(\&fastcgi_daemon, port(8082), 'hold');
$t->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

my $p8081 = '127.0.0.1:' . port(8081);
my $p8082 = '127.0.0.1:' . port(8082);
my $p8083 = '127.0.0.1:' . port(8083);
my $p8084 = '127.0.0.1:' . port(8084);

like(http_get('/plain'), qr/ 200 .*peer:127\.0\.0\.1 /s, 'no bind');
like(http_get('/bind'), qr/ 200 .*peer:127\.0\.0\.2 /s, 'bind');
like(http_get('/bind_var?a=127.0.0.2'), qr/ 200 .*peer:127\.0\.0\.2 /s,
	'bind to a variable');
like(http_get('/server_bind/inherited'), qr/ 200 .*peer:127\.0\.0\.2 /s,
	'bind inherited');
like(http_get('/server_bind/off'), qr/ 200 .*peer:127\.0\.0\.1 /s,
	'bind off');

like(http_get('/tries2'), qr/ 502 .*X-Addr: \Q$p8083, $p8084\E\x0d/s,
	'two tries');
like(http_get('/tries3'),
	qr/ 200 .*X-Addr: \Q$p8083, $p8084, $p8081\E\x0d/s, 'three tries');
like(http_get('/tries0'),
	qr/ 200 .*X-Addr: \Q$p8083, $p8084, $p8081\E\x0d/s, 'no limit');

like(http_get('/timeout'), qr/ 504 .*X-Addr: \Q$p8082\E\x0d/s,
	'next upstream timeout');
like(http_get('/notimeout'), qr/ 200 .*X-Addr: \Q$p8082, $p8081\E\x0d/s,
	'no next upstream timeout');

like(post('/send'), qr/ 504 /, 'send timeout');
like(post('/send_read'), qr/ 200 .*body:8000000\n/s, 'send timeout, read');

is(body(http_get('/lowat')), body(http_get('/plain')), 'send_lowat');

like(http_get('/plain'), qr/ 200 .* ka:0 /s, 'no socket keepalive');
like(http_get('/keepalive'), qr/ 200 .* ka:1 /s, 'socket keepalive');
like(http_get('/keepalive/off'), qr/ 200 .* ka:0 /s, 'socket keepalive off');

sub body {
	my ($r) = @_;
	my ($code) = $r =~ m!^HTTP/1\.\d (\d+)!;
	my ($b) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return ($code || 'none') . ':' . ($b // '');
}

sub post {
	my ($uri) = @_;
	my $len = 8000000;
	return http(<<EOF . ('x' x $len), timeout => 10);
POST $uri HTTP/1.0
Host: localhost
Content-Length: $len

EOF
}

sub keepalive_timer {
	my ($peer, $local) = @_;
	my $hex = sub {
		my ($host, $port) = @_;
		sprintf('%08X:%04X', unpack('V', inet_aton($host)), $port);
	};
	my ($from, $to) = ($hex->(@$peer), $hex->(@$local));
	for (1 .. 200) {
		my $timer = 'none';
		open my $fh, '<', '/proc/net/tcp' or return 'none';
		while (<$fh>) {
			my @f = split;
			next unless @f > 5 && $f[1] eq $from && $f[2] eq $to;
			($timer) = split /:/, $f[5];
			last;
		}
		return $timer eq '02' ? 1 : $timer eq '00' ? 0 : $timer
			unless $timer eq '01';
		select undef, undef, undef, 0.01;
	}
	return 'unacked';
}

sub fastcgi_daemon {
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

	my @held;

	while (my $client = $server->accept()) {
		if ($mode eq 'hold') {
			push @held, $client;
			next;
		}

		my ($id, $body) = (1, 0);

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			last unless defined readn($client, $len + $pad);
			$body += $len if $type == 5;
			last if $type == 5 && $len == 0;
		}

		my $ka = keepalive_timer(
			[ $client->peerhost(), $client->peerport() ],
			[ $client->sockhost(), $client->sockport() ]);

		my $out = "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
			. 'peer:' . $client->peerhost() . " ka:$ka body:$body\n";

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

		close $client;
	}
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
