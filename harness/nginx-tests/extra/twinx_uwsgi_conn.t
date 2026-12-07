#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ inet_aton /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => '127.0.0.2 local address required')
	unless defined IO::Socket::INET->new(LocalAddr => '127.0.0.2');

my $t = Test::Nginx->new()->has(qw/http uwsgi/)->plan(20)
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

    # nginx sends no uwsgi vars of its own: the responder reads the body by
    # this one
    uwsgi_param CONTENT_LENGTH $content_length;

    # 8081 answers, 8082 never answers, 8083 and 8084 have no listener (a
    # connection to them is refused), 8085 answers after 1.5 seconds, 8086
    # has a full listen queue, 8087 answers 500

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

    upstream timeout {
        server 127.0.0.1:8082;
        server 127.0.0.1:8081;
    }

    upstream notimeout {
        server 127.0.0.1:8082;
        server 127.0.0.1:8081;
    }

    upstream next500 {
        server 127.0.0.1:8087;
        server 127.0.0.1:8081;
    }

    upstream nextdefault {
        server 127.0.0.1:8087;
        server 127.0.0.1:8081;
    }

    upstream nextoff {
        server 127.0.0.1:8083;
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain {
            uwsgi_pass 127.0.0.1:8081;
        }

        location /bind {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_bind 127.0.0.2;
        }

        location /bind_var {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_bind $arg_a;
        }

        location /server_bind {
            uwsgi_bind 127.0.0.2;

            location /server_bind/inherited {
                uwsgi_pass 127.0.0.1:8081;
            }

            location /server_bind/off {
                uwsgi_pass 127.0.0.1:8081;
                uwsgi_bind off;
            }
        }

        location /tries2 {
            uwsgi_pass tries2;
            uwsgi_next_upstream_tries 2;
        }

        location /tries3 {
            uwsgi_pass tries3;
            uwsgi_next_upstream_tries 3;
        }

        location /tries0 {
            uwsgi_pass tries0;
        }

        location /timeout {
            uwsgi_pass timeout;
            uwsgi_read_timeout 500ms;
            uwsgi_next_upstream_timeout 200ms;
        }

        location /notimeout {
            uwsgi_pass notimeout;
            uwsgi_read_timeout 500ms;
        }

        location /next500 {
            uwsgi_pass next500;
            uwsgi_next_upstream error timeout http_500;
        }

        location /nextdefault {
            uwsgi_pass nextdefault;
        }

        location /nextoff {
            uwsgi_pass nextoff;
            uwsgi_next_upstream off;
        }

        location /read {
            uwsgi_pass 127.0.0.1:8085;
            uwsgi_read_timeout 1s;
        }

        location /read_default {
            uwsgi_pass 127.0.0.1:8085;
        }

        location /connect {
            uwsgi_pass 127.0.0.1:8086;
            uwsgi_connect_timeout 1s;
        }

        location /send {
            uwsgi_pass 127.0.0.1:8082;
            uwsgi_send_timeout 500ms;
        }

        location /send_read {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_send_timeout 500ms;
        }

        location /keepalive {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_socket_keepalive on;
        }
    }
}

EOF

$t->run_daemon(\&uwsgi_daemon, port(8081), 'answer');
$t->run_daemon(\&uwsgi_daemon, port(8082), 'hold');
$t->run_daemon(\&uwsgi_daemon, port(8085), 'slow');
$t->run_daemon(\&full_queue_daemon, port(8086), $t->testdir());
$t->run_daemon(\&uwsgi_daemon, port(8087), 'error');
$t->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082, 8085, 8087;
for (1 .. 50) {
	last if -e $t->testdir() . '/full';
	select undef, undef, undef, 0.1;
}

my $p8081 = '127.0.0.1:' . port(8081);
my $p8082 = '127.0.0.1:' . port(8082);
my $p8083 = '127.0.0.1:' . port(8083);
my $p8084 = '127.0.0.1:' . port(8084);
my $p8087 = '127.0.0.1:' . port(8087);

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

like(http_get('/next500'), qr/ 200 .*X-Addr: \Q$p8087, $p8081\E\x0d/s,
	'next upstream http_500');
like(http_get('/nextdefault'), qr/ 500 .*X-Addr: \Q$p8087\E\x0d/s,
	'next upstream default, 500 passed');
like(http_get('/nextoff'), qr/ 502 .*X-Addr: \Q$p8083\E\x0d/s,
	'next upstream off');

like(http_get('/read'), qr/ 504 /, 'read timeout');
like(http_get('/read_default'), qr/ 200 .*peer:127\.0\.0\.1 /s,
	'read timeout default');

like(http_get('/connect', timeout => 5), qr/ 504 /, 'connect timeout');

like(post('/send'), qr/ 504 /, 'send timeout');
like(post('/send_read'), qr/ 200 .*body:8000000 /s, 'send timeout, read');

like(http_get('/plain'), qr/ 200 .*ka:0\n/s, 'no socket keepalive');
like(http_get('/keepalive'), qr/ 200 .*ka:1\n/s, 'socket keepalive');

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
	open my $fh, '<', '/proc/net/tcp' or return 0;
	while (<$fh>) {
		my @f = split;
		next unless @f > 5 && $f[1] eq $from && $f[2] eq $to;
		my ($tr) = split /:/, $f[5];
		return $tr eq '02' ? 1 : 0;
	}
	return 0;
}

sub uwsgi_daemon {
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

		my $h = readn($client, 4);
		next unless defined $h;
		my (undef, $size) = unpack('Cv', $h);
		my $vars = readn($client, $size);
		next unless defined $vars;

		my %vars;
		while (length $vars >= 4) {
			my $kl = unpack('v', substr($vars, 0, 2, ''));
			my $k = substr($vars, 0, $kl, '');
			my $vl = unpack('v', substr($vars, 0, 2, ''));
			$vars{$k} = substr($vars, 0, $vl, '');
		}

		my $len = $vars{CONTENT_LENGTH} || 0;
		my $body = 0;
		while ($body < $len) {
			my $n = $len - $body > 65536 ? 65536 : $len - $body;
			my $got = readn($client, $n);
			last unless defined $got;
			$body += length $got;
		}

		select undef, undef, undef, 1.5 if $mode eq 'slow';

		my $ka = keepalive_timer(
			[ $client->peerhost(), $client->peerport() ],
			[ $client->sockhost(), $client->sockport() ]);

		my $status = $mode eq 'error' ? '500 Internal Server Error'
			: '200 OK';

		print $client "HTTP/1.0 $status\r\nContent-Type: text/plain\r\n\r\n"
			. 'peer:' . $client->peerhost() . " body:$body ka:$ka\n";

		close $client;
	}
}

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
