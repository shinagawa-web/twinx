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
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_upstream_zone/)
	->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 1;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver 127.0.0.1:%%PORT_8982_UDP%% ipv6=off valid=1s;

    log_format tried $upstream_addr;

    upstream limited {
        zone limited 128k;
        server limited.example.com:%%PORT_8081%% resolve max_conns=1 max_fails=0;
    }

    upstream failing {
        zone failing 128k;
        server failing.example.com:%%PORT_8082%% resolve max_fails=1 fail_timeout=60s;
    }

    server {
        listen      127.0.0.1:8080;
        proxy_pass  limited;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  failing;
        access_log  %%TESTDIR%%/failing.log tried;
    }

    server {
        listen      127.0.0.2:8081;
        listen      127.0.0.2:8082;
        listen      127.0.0.3:8082;
        return      "from $server_addr;";
    }
}

END

$t->write_file('limited', '1');
$t->write_file('failing', '1 2');
$t->run_daemon(\&dns_daemon, port(8982), $t);
$t->run_daemon(\&open_daemon, port(8081));
$t->waitforfile($t->testdir() . '/' . port(8982));
$t->waitforsocket('127.0.0.1:' . port(8081));
$t->run();

my $first = seen(8080, '127.0.0.1', 5);
ok($first, 'limited resolved');
is(answers(8080, 1), '', 'limit reached');

ok(seen(8083, '127.0.0.2', 5), 'failing resolved');
answers(8083, 4);

$t->write_file('limited', '1 2');
$t->write_file('failing', '1 2 3');

ok(seen(8080, '127.0.0.2', 6), 'limited address added');
ok(seen(8083, '127.0.0.3', 6), 'failing address added');

unlike(answers(8080, 6), qr/127\.0\.0\.1/, 'limit kept after the change');
answers(8083, 6);

undef $first;
ok(seen(8080, '127.0.0.1', 3), 'count given back');

$t->stop();

my $refused = '127.0.0.1:' . port(8082);
is(scalar(() = $t->read_file('failing.log') =~ /\Q$refused\E/g), 1,
	'failure kept after the change');

sub seen {
	my ($port, $addr, $seconds) = @_;
	my $end = time() + $seconds;
	while (time() < $end) {
		my $s = stream('127.0.0.1:' . port($port));
		return $s if $s->read() =~ /from \Q$addr\E;/;
		undef $s;
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub answers {
	my ($port, $count) = @_;
	return join '', map { stream('127.0.0.1:' . port($port))->read() }
		1 .. $count;
}

sub open_daemon {
	my ($port) = @_;

	my $server = IO::Socket::IP->new(
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Type => SOCK_STREAM,
		Listen => 16,
		ReuseAddr => 1
	)
		or die "Can't create listening socket: $@\n";

	local $SIG{PIPE} = 'IGNORE';
	my $select = IO::Select->new($server);

	while (1) {
		for my $s ($select->can_read()) {
			if ($s == $server) {
				my $client = $server->accept() or next;
				syswrite($client, 'from 127.0.0.1;');
				$select->add($client);
				next;
			}
			next if sysread($s, my $data, 65536);
			$select->remove($s);
			close $s;
		}
	}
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
