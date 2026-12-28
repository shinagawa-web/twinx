#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::IP;
use Socket qw/ SOCK_DGRAM SOCK_STREAM /;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy upstream_zone/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 1;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off valid=1s;

    upstream limited {
        zone limited 128k;
        server limited.example.com:%%PORT_8081%% resolve max_conns=1 max_fails=0;
    }

    upstream failing {
        zone failing 128k;
        server failing.example.com:%%PORT_8082%% resolve max_fails=1 fail_timeout=60s;
    }

    add_header X-Tried $upstream_addr always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /limited {
            proxy_pass http://limited;
        }

        location /failing {
            proxy_pass http://failing;
        }
    }

    server {
        listen       127.0.0.2:8081;
        listen       127.0.0.2:8082;
        listen       127.0.0.3:8082;
        server_name  localhost;

        location / {
            return 200 "from $server_addr;";
        }
    }
}

END

$t->write_file('limited', '1');
$t->write_file('failing', '1 2');
$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->run_daemon(\&slow_daemon, port(8081));
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->waitforsocket('127.0.0.1:' . port(8081));
$t->run();

my $refused = '127.0.0.1:' . port(8082);

ok(seen('/limited/ready', '127.0.0.1:' . port(8081), 5), 'limited resolved');
ok(seen('/failing', $refused, 5), 'failed server tried');

my $first = http_get('/limited/slow', start => 1);
select undef, undef, undef, 0.3;
like(http_get('/limited/quick'), qr/ 502 /, 'limit reached');

$t->write_file('limited', '1 2');
$t->write_file('failing', '1 2 3');

ok(seen('/limited/quick', '127.0.0.2:' . port(8081), 6), 'limited address added');
my $answers = seen('/failing', '127.0.0.3:' . port(8082), 6);
ok($answers, 'failing address added');

is(tried('/limited/quick', '127.0.0.1:' . port(8081)), 0, 'limit kept after the change');
unlike($answers . http_get('/failing') . http_get('/failing'),
	qr/X-Tried: .*\Q$refused\E/, 'failure kept after the change');

like(rest($first), qr/slow answer/, 'first request answered');
ok(seen('/limited/quick', '127.0.0.1:' . port(8081), 3), 'count given back');

sub seen {
	my ($uri, $addr, $seconds) = @_;
	my ($end, $answers) = (time() + $seconds, '');
	while (time() < $end) {
		my $answer = http_get($uri);
		$answers .= $answer;
		return $answers if $answer =~ /X-Tried: .*\Q$addr\E/;
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub tried {
	my ($uri, $addr) = @_;
	return scalar grep { http_get($uri) =~ /X-Tried: .*\Q$addr\E/ } 1 .. 6;
}

sub rest {
	my ($s) = @_;
	my $answer = '';
	while (IO::Select->new($s)->can_read(8)) {
		sysread($s, $answer, 65536, length $answer) or last;
	}
	return $answer;
}

sub slow_daemon {
	my ($port) = @_;

	my $server = IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Type => SOCK_STREAM,
		Listen => 16,
		ReuseAddr => 1
	)
		or die "Can't create listening socket: $@\n";

	my $select = IO::Select->new($server);
	my ($slow, $until);

	while (1) {
		for my $s ($select->can_read(0.1)) {
			if ($s == $server) {
				$select->add($server->accept());
				next;
			}
			$select->remove($s);
			my $read = sysread($s, my $data, 65536);
			if ($read && $data =~ m!^GET /limited/slow!) {
				($slow, $until) = ($s, time() + 7);
				next;
			}
			answer($s, 'quick answer') if $read;
			close $s;
		}
		if ($slow && time() >= $until) {
			answer($slow, 'slow answer');
			close $slow;
			undef $slow;
		}
	}
}

sub answer {
	my ($s, $body) = @_;
	syswrite($s, "HTTP/1.1 200 OK\r\nConnection: close\r\n"
		. 'Content-Length: ' . length($body) . "\r\n\r\n$body");
}

sub dns_daemon {
	my ($port, $t) = @_;

	my $s = IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Type => SOCK_DGRAM,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $@\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	while (1) {
		my $peer = $s->recv(my $data, 65536);
		next unless $peer;

		my $name = $data =~ /failing/ ? 'failing' : 'limited';
		my @last = split ' ', $t->read_file($name) || 1;

		$s->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, scalar @last, 0, 0)
			. substr($data, 12)
			. join('', map {
				pack('n3Nn C4', 0xc00c, 1, 1, 1, 4, 127, 0, 0, $_)
			} @last),
			0, $peer);
	}
}
