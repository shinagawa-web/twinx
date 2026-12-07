#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Time::HiRes qw/time/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    # 8081 answers, 8082 has a full listen queue

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /short {
            fastcgi_pass 127.0.0.1:8082;
            fastcgi_connect_timeout 500ms;
            error_log %%TESTDIR%%/short.log;
        }

        location /long {
            fastcgi_pass 127.0.0.1:8082;
            fastcgi_connect_timeout 2500ms;
        }

        location /server {
            fastcgi_connect_timeout 500ms;

            location /server/inherited {
                fastcgi_pass 127.0.0.1:8082;
            }
        }

        location /answer {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_connect_timeout 500ms;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run_daemon(\&full_queue_daemon, port(8082), $t->testdir());
$t->plan(7)->run();

$t->waitforsocket('127.0.0.1:' . port(8081));
for (1 .. 50) {
	last if -e $t->testdir() . '/full';
	select undef, undef, undef, 0.1;
}

my ($r, $elapsed) = timed('/short');
like($r, qr/ 504 /, 'short connect timeout');
cmp_ok($elapsed, '<', 2, 'short connect timeout is short');

like($t->read_file('short.log'),
	qr/upstream timed out .* while connecting to upstream/,
	'connect timeout logged');

($r, $elapsed) = timed('/long');
like($r, qr/ 504 /, 'long connect timeout');
cmp_ok($elapsed, '>=', 2.2, 'long connect timeout waits');

($r, $elapsed) = timed('/server/inherited');
ok($r =~ / 504 / && $elapsed < 2, 'connect timeout inherited');

like(http_get('/answer'), qr/ 200 .*peer:127\.0\.0\.1\n/s,
	'connect timeout, backend accepts');

sub timed {
	my ($uri) = @_;
	my $start = time();
	my $r = http_get($uri, timeout => 10);
	return ($r, time() - $start);
}

sub fastcgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $id = 1;

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			last unless defined readn($client, $len + $pad);
			last if $type == 5 && $len == 0;
		}

		my $out = "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
			. 'peer:' . $client->peerhost() . "\n";

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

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
