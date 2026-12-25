#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream udp/)->plan(8);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  ended  "$server_port $session_time $upstream_bytes_sent $bytes_sent";
    access_log  %%TESTDIR%%/ended.log  ended;

    proxy_timeout        500ms;
    proxy_upload_rate    1000;
    proxy_download_rate  1000;

    server {
        listen      127.0.0.1:8080;
        listen      127.0.0.1:8081;
        listen      127.0.0.1:8082;
        proxy_pass  127.0.0.1:8090;
    }

    server {
        listen      127.0.0.1:8083;
        proxy_pass  127.0.0.1:8091;
    }

    server {
        listen      127.0.0.1:%%PORT_8984_UDP%% udp;
        listen      127.0.0.1:%%PORT_8985_UDP%% udp;
        listen      127.0.0.1:%%PORT_8986_UDP%% udp;
        proxy_pass  127.0.0.1:%%PORT_8992_UDP%%;
    }
}

END

my ($silent, $source) = map {
	IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port($_),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n"
} 8090, 8091;

my $datagrams = IO::Socket::INET->new(
	Proto => 'udp',
	LocalAddr => '127.0.0.1:' . port(8992, udp => 1)
)
	or die "Can't create upstream socket: $!\n";

$t->run();

my %client = map { $_ => client('tcp', port($_)) } 8080 .. 8083;
$client{$_} = client('udp', port($_, udp => 1)) for 8984 .. 8986;

$client{8080}->syswrite('x' x 2500);
$client{8081}->syswrite('x' x 800);

my $sending = $source->accept();
$sending->syswrite('x' x 2500);

my %peer;

for (8984 .. 8986) {
	$client{$_}->send('x');
	IO::Select->new($datagrams)->can_read(5) or last;
	$peer{$_} = $datagrams->recv(my $data, 10);
}

$datagrams->send('x' x 900, 0, $peer{8984});
$datagrams->send('x' x 90, 0, $peer{8984});
$client{8985}->send('x' x 900);

my %ended = ended($t, 7);

is($ended{port(8080)}[1], 2500, 'upload with pauses over the timeout');
is($ended{port(8083)}[2], 2500, 'download with pauses over the timeout');
cmp_ok($ended{port(8081)}[0], '>', 1.15, 'whole timeout after a pause');
ok(quiet($ended{port(8082)}[0]), 'timeout without a pause');

is($ended{port(8984, udp => 1)}[2], 990, 'udp download');
cmp_ok($ended{port(8984, udp => 1)}[0], '>', 1.2, 'udp download, whole timeout');
cmp_ok($ended{port(8985, udp => 1)}[0], '>', 1.2, 'udp upload, whole timeout');
ok(quiet($ended{port(8986, udp => 1)}[0]), 'udp timeout without a pause');

sub client {
	my ($proto, $port) = @_;
	return IO::Socket::INET->new(
		Proto => $proto,
		PeerAddr => "127.0.0.1:$port"
	)
		or die "Can't create socket: $!\n";
}

sub ended {
	my ($t, $sessions) = @_;
	my @lines;

	for (1 .. 100) {
		@lines = split /\n/, $t->read_file('ended.log');
		last if @lines >= $sessions;
		select undef, undef, undef, 0.1;
	}

	my %ended;
	for (reverse @lines) {
		my ($port, @values) = split / /;
		$ended{$port} = \@values;
	}
	return %ended;
}

sub quiet {
	my ($seconds) = @_;
	return $seconds > 0.4 && $seconds < 1.1;
}
