#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use POSIX qw/ EAGAIN /;
use Socket qw/ SOL_SOCKET SO_RCVBUF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

local $SIG{PIPE} = 'IGNORE';

my $t = Test::Nginx->new()
	->has(qw/stream stream_ssl stream_return socket_ssl/)
	->has_daemon('openssl');

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    ssl_certificate      localhost.crt;
    ssl_certificate_key  localhost.key;

    log_format  port  "$server_port:$status";
    access_log  %%TESTDIR%%/stream.log  port;

    proxy_timeout  1s;

    server {
        listen      127.0.0.1:8443 ssl;
        proxy_pass  127.0.0.1:8081;
    }

    server {
        listen      127.0.0.1:8444 ssl;
        proxy_pass  127.0.0.1:8081;
        ssl_conf_command  Options KTLS;
    }

    server {
        listen      127.0.0.1:8445;
        proxy_pass  127.0.0.1:8082;
        proxy_ssl   on;
    }

    server {
        listen      127.0.0.1:8446 ssl;
        return      OK;
    }

    server {
        listen      127.0.0.1:8447 ssl;
        proxy_pass  127.0.0.1:8083;
    }

    server {
        listen      127.0.0.1:8448;
        proxy_pass  127.0.0.1:8084;
        proxy_ssl   on;
    }
}

EOC

$t->write_file('openssl.conf', <<EOC);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOC

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->run_daemon(\&daemon, $t, port(8081), 'send');
$t->run_daemon(\&daemon, $t, port(8082), 'tls');
$t->run_daemon(\&daemon, $t, port(8083), 'idle');
$t->run_daemon(\&daemon, $t, port(8084), 'slow');
$t->try_run('no ssl_conf_command')->plan(9);
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081 .. 8084;

my $s = tls(8443);
ok(logged($t, 8443), 'client does not read, logged');
ok(closed($s), 'client does not read, closed');
undef $s;

$s = tls(8444);
ok(logged($t, 8444), 'client does not read, ktls, logged');
ok(closed($s), 'client does not read, ktls, closed');
undef $s;

$s = IO::Socket::INET->new('127.0.0.1:' . port(8445))
	or die "Can't connect: $!\n";
$s->blocking(0);
for (1 .. 500) {
	last if -s "$d/stream.log" && logged($t, 8445, 1);
	1 while $s->syswrite('x' x 65536);
	select undef, undef, undef, 0.02;
}
ok(logged($t, 8445), 'upstream does not read, logged');
ok(closed($s), 'upstream does not read, closed');
undef $s;

is(end(8446), 'OK close_notify', 'close_notify after return');
is(end(8447), ' close_notify', 'close_notify after timeout');

$s = IO::Socket::INET->new('127.0.0.1:' . port(8448))
	or die "Can't connect: $!\n";
$s->syswrite('x' x 65536) for 1 .. 128;
close $s;
$t->waitforfile("$d/slow");
is($t->read_file('slow'), '8388608 close_notify', 'slow upstream gets all');

sub tls {
	my ($port) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port($port)
	)
		or die "Can't connect: $!\n";
	setsockopt($s, SOL_SOCKET, SO_RCVBUF, 4096);
	return IO::Socket::SSL->start_SSL($s,
		SSL_verify_mode => IO::Socket::SSL::SSL_VERIFY_NONE())
		|| die "Can't start TLS\n";
}

sub logged {
	my ($t, $port, $tries) = @_;
	my $line = port($port) . ':200';
	for (1 .. $tries || 100) {
		return 1 if $t->read_file('stream.log') =~ /^$line$/m;
		select undef, undef, undef, 0.1 unless $tries;
	}
	return 0;
}

sub closed {
	my ($s) = @_;
	$s->blocking(0);
	for (1 .. 50) {
		my $n = POSIX::write(fileno($s), 'x', 1);
		return 1 if !defined $n && $! != EAGAIN;
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub end {
	my ($port) = @_;
	my $s = tls($port);
	my $got = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(8);
		1 while $s->sysread($got, 1024, length $got);
		alarm(0);
	};
	alarm(0);
	return $got . received($s);
}

sub received {
	my ($s) = @_;
	my $shutdown = Net::SSLeay::get_shutdown($s->_get_ssl_object());
	return $shutdown & 2 ? ' close_notify' : ' eof';
}

sub daemon {
	my ($t, $port, $mode) = @_;
	my $d = $t->testdir();
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my @held;
	while (my $client = $server->accept()) {
		if ($mode eq 'tls' || $mode eq 'slow') {
			$client = IO::Socket::SSL->start_SSL($client,
				SSL_server => 1,
				SSL_cert_file => "$d/localhost.crt",
				SSL_key_file => "$d/localhost.key",
				Timeout => 2) or next;
		}
		if ($mode eq 'send') {
			my ($data, $off) = ('x' x 8388608, 0);
			while ($off < length $data) {
				my $n = $client->syswrite($data, 65536, $off) or last;
				$off += $n;
			}
			next;
		}
		if ($mode eq 'slow') {
			my $total = 0;
			while (my $n = $client->sysread(my $buf, 65536)) {
				$total += $n;
				select undef, undef, undef, 0.005;
			}
			$t->write_file('slow.tmp', $total . received($client));
			rename "$d/slow.tmp", "$d/slow";
			next;
		}
		push @held, $client;
	}
}
