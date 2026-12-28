#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;
use Socket qw/ inet_aton /;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy upstream_keepalive/)
	->has(qw/upstream_ip_hash upstream_least_conn socket_ssl/)
	->has_daemon('openssl')->plan(26);

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system("openssl req -x509 -new -config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->write_file('index.html', 'SEE-THIS');

pipe(my $told, my $tell) or die "Can't create pipe: $!\n";
pipe(my $asked, my $ask) or die "Can't create pipe: $!\n";

$t->run_daemon(\&http_daemon, port(8083), $asked, $tell);
$t->waitforsocket('127.0.0.1:' . port(8083));

my $backends = <<'END';

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            add_header X-Connection $server_port-$connection;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            add_header X-Connection $server_port-$connection;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://u;
        }
    }

END

start($t, <<'END' . $backends);

    upstream u {
        ip_hash;
        server 127.0.0.1:8081;
        server 127.0.0.1:8082;
        keepalive 4;
    }

END

my @n = map { connection('/') } 1 .. 4;
ok($n[0], 'ip_hash');
is($n[1], $n[0] || 'none', 'ip_hash, same server and connection');
is($n[3], $n[0] || 'none', 'ip_hash, again');

start($t, <<'END' . $backends);

    upstream u {
        server 127.0.0.1:8081;
        server 127.0.0.1:8082;
        keepalive 4;
        ip_hash;
    }

END

@n = map { connection('/') } 1 .. 2;
is(substr($n[1] || '', 0, 4), substr($n[0] || 'none', 0, 4), 'ip_hash after keepalive, same server');

start($t, <<'END' . $backends);

    upstream u {
        least_conn;
        server 127.0.0.1:8081;
        server 127.0.0.1:8082;
        keepalive 4;
    }

END

@n = map { connection('/') } 1 .. 4;
ok($n[0], 'least_conn');
is($n[2], $n[0] || 'none', 'least_conn, kept connection');
is($n[3], $n[1] || 'none', 'least_conn, other kept connection');
isnt(substr($n[0] || '', 0, 4), substr($n[1] || '', 0, 4), 'least_conn, servers in turn');

start($t, <<'END');

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_socket_keepalive on;

        location / {
            proxy_pass http://127.0.0.1:8083/timer;
        }
        location /off {
            proxy_pass http://127.0.0.1:8083/timer;
            proxy_socket_keepalive off;
        }
    }

END

like(http_get('/'), qr/ 200 .*ka:1$/s, 'proxy_socket_keepalive on');
like(http_get('/off'), qr/ 200 .*ka:0$/s, 'proxy_socket_keepalive off');

start($t, <<'END');

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass https://127.0.0.1:8081;
        }
        location /v2 {
            proxy_pass https://127.0.0.1:8081/;
            proxy_ssl_protocols TLSv1.2;
        }
        location /v3 {
            proxy_pass https://127.0.0.1:8081/;
            proxy_ssl_protocols TLSv1.3;
        }
        location /both {
            proxy_pass https://127.0.0.1:8081/;
            proxy_ssl_protocols TLSv1.2 TLSv1.3;
        }
        location /no {
            proxy_pass https://127.0.0.1:8082/;
            proxy_ssl_protocols TLSv1.2;
        }
        location /only {
            proxy_pass https://127.0.0.1:8082/;
        }
        location /outer {
            proxy_ssl_protocols TLSv1.2;

            location /outer/in {
                proxy_pass https://127.0.0.1:8081/;
            }
            location /outer/own {
                proxy_pass https://127.0.0.1:8081/;
                proxy_ssl_protocols TLSv1.3;
            }
        }
    }

    server {
        listen       127.0.0.1:8081 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_protocols TLSv1.2 TLSv1.3;

        location / {
            add_header X-Protocol $ssl_protocol;
        }
    }

    server {
        listen       127.0.0.1:8082 ssl;
        server_name  localhost;

        ssl_certificate localhost.crt;
        ssl_certificate_key localhost.key;
        ssl_protocols TLSv1.3;
    }

END

like(http_get('/'), qr/^X-Protocol: TLSv1\.3\x0d$/m, 'default protocols');
like(http_get('/v2'), qr/^X-Protocol: TLSv1\.2\x0d$/m, 'TLSv1.2');
like(http_get('/v3'), qr/^X-Protocol: TLSv1\.3\x0d$/m, 'TLSv1.3');
like(http_get('/both'), qr/^X-Protocol: TLSv1\.3\x0d$/m, 'both protocols');
like(http_get('/only'), qr/SEE-THIS/, 'server with one protocol');
like(http_get('/no'), qr/^HTTP\/1\.1 502 /, 'no protocol in common');
like(http_get('/outer/in'), qr/^X-Protocol: TLSv1\.2\x0d$/m, 'protocols inherited');
like(http_get('/outer/own'), qr/^X-Protocol: TLSv1\.3\x0d$/m, 'own protocols');

start($t, <<'END');

    log_format code "$uri $status";

    upstream u {
        server 127.0.0.1:8083;
        keepalive 1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/code.log code;

        location /ping {
            return 200 pong;
        }
        location /default {
            proxy_pass http://127.0.0.1:8083;
        }
        location /off {
            proxy_pass http://127.0.0.1:8083;
            proxy_ignore_client_abort off;
        }
        location /on {
            proxy_pass http://u;
            proxy_ignore_client_abort on;

            location /on/off {
                proxy_pass http://127.0.0.1:8083;
                proxy_ignore_client_abort off;
            }
            location /on/in {
                proxy_pass http://127.0.0.1:8083;
            }
        }
    }

END

is(leave($told, $ask, '/default'), 'closed', 'client gone');
is(leave($told, $ask, '/off'), 'closed', 'client gone, off');
is(leave($told, $ask, '/on'), 'open', 'client gone, on');
is(leave($told, $ask, '/on/in'), 'open', 'client gone, inherited');
is(leave($told, $ask, '/on/off'), 'closed', 'client gone, off below on');
is(leave($told, $ask, '/on/body'), 'open', 'client gone in the body, on');
is(leave($told, $ask, '/default/body'), 'closed', 'client gone in the body');

$t->stop();
like($t->read_file('code.log'), qr!^/off 499$!m, 'client gone, status');

sub start {
	my ($t, $conf) = @_;

	$t->stop();
	$t->write_file_expand('nginx.conf', <<'END' . $conf . "}\n");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

END

	eval { $t->run(); };
}

sub connection {
	my ($uri) = @_;
	my $r = http_get($uri);
	return defined $r && $r =~ /^X-Connection: (\S+)\x0d$/m ? $1 : undef;
}

sub leave {
	my ($told, $ask, $uri) = @_;

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or return undef;

	$s->print("GET $uri HTTP/1.1\r\nHost: localhost\r\n\r\n");
	return 'no request' unless (hear($told) || '') eq 'request';

	my $before = http_get('/ping') || '';
	$s->close();
	my $after = http_get('/ping') || '';
	syswrite $ask, '?';

	my $state = hear($told);
	return "$before$after" =~ /pong.*pong$/s ? $state : 'no pong';
}

sub hear {
	my ($told) = @_;
	my $word = '';
	return undef unless IO::Select->new($told)->can_read(10);
	sysread $told, $word, 7;
	return $word =~ s/ +$//r;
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

sub http_daemon {
	my ($port, $asked, $tell) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $uri = '';

		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if (/^\x0d?\x0a?$/);
		}

		next unless $uri;

		if ($uri eq '/timer') {
			my $ka = keepalive_timer(
				[ $client->peerhost(), $client->peerport() ],
				[ $client->sockhost(), $client->sockport() ]);

			print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nka:$ka";
			close $client;
			next;
		}

		my $head = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\n";

		print $client "${head}SE" if $uri =~ /body/;

		syswrite $tell, 'request';
		sysread $asked, my $buf, 1;

		my $state = 'open';

		if (IO::Select->new($client)->can_read(0)) {
			$state = 'closed' unless $client->sysread($buf, 1);
		}

		syswrite $tell, sprintf('%-7s', $state);

		print $client $uri =~ /body/ ? 'EN' : "${head}SEEN";
		close $client;
	}
}
