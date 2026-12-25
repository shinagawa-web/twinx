#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_start http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http stream udp/)->plan(11);

$t->todo_alerts();

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
    worker_connections 12;
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 ok;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen        127.0.0.1:%%PORT_8980_UDP%% udp;
        proxy_pass    127.0.0.1:%%PORT_8981_UDP%%;
        proxy_timeout 1s;
    }
}

END

$t->run_daemon(\&udp_daemon, port(8981), $t);
$t->run();
$t->waitforfile($t->testdir() . '/' . port(8981));

crowd('all places free');

like(http_get('/'), qr/ 200 .*ok$/s, 'http is answered after the sessions');

my $held = http_start("GET / HTTP/1.0\r\n");
select undef, undef, undef, 0.3;

crowd('one place held');

$held->print("Host: localhost\r\n\r\n");
like(http_end($held), qr/ 200 .*ok$/s, 'the held request is answered');
is(ask(client(), 5), 'got:hello', 'a new session is answered after the sessions');

$t->stop();

my $log = $t->read_file('error.log');

like($log, qr/\[alert\] \d+#\d+: 12 worker_connections are not enough$/m,
	'no place for the client is logged');
like($log, qr/\[alert\] \d+#\d+: \*\d+ 12 worker_connections are not enough while connecting to upstream, udp client: 127.0.0.1, server: 127.0.0.1:${\ port(8980)}, upstream: "127.0.0.1:${\ port(8981)}", bytes from\/to client:5\/0, bytes from\/to upstream:0\/0$/m,
	'no place for the connection to upstream is logged');

sub crowd {
	my ($name) = @_;
	my @clients = map { client() } 1 .. 20;
	$_->send('hello') for @clients;
	select undef, undef, undef, 0.4;
	my @replies = map { reply($_, 0) } @clients;

	is($replies[0], 'got:hello', "the first session is answered, $name");
	is($replies[-1], '', "a session without a place is not answered, $name");
	cmp_ok(scalar(grep { $_ } @replies), '<', 12,
		"a session takes more than one place, $name");

	select undef, undef, undef, 2;
}

sub client {
	my $s = IO::Socket::INET->new(
		Proto => 'udp',
		PeerAddr => '127.0.0.1:' . port(8980)
	)
		or die "Can't create socket: $!\n";
	return $s;
}

sub ask {
	my ($s, $timeout) = @_;
	$s->send('hello');
	return reply($s, $timeout);
}

sub reply {
	my ($s, $timeout) = @_;
	my $reply = '';
	$s->recv($reply, 65536) if IO::Select->new($s)->can_read($timeout);
	return $reply;
}

sub udp_daemon {
	my ($port, $t) = @_;

	my $socket = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $!\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	my $data;

	while (my $peer = $socket->recv($data, 65536)) {
		$socket->send("got:$data", 0, $peer);
	}
}
