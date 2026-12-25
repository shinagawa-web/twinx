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
use POSIX ();

my $size = 12_000_000;
my $clients = 4;
my @cases = map { my $k = $_; map { my $e = $_; map { "$k/$e/$_" } $k eq 'grpc' ? qw/memory file/ : qw/memory file off/ }
	qw/hold close/ } qw/grpc proxy/;

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc proxy/)
	->plan(scalar @cases);

my $locations = '';

for my $kind (qw/grpc proxy/) {
	for my $end (qw/hold close/) {
		my $to = '127.0.0.1:' . ($end eq 'hold' ? 8081 : 8082);
		my $pass = $kind eq 'grpc' ? "grpc_pass grpc://$to;"
			: "proxy_pass http://$to; proxy_http_version 2;";

		for my $how ($kind eq 'grpc' ? qw/memory file/ : qw/memory file off/) {
			$locations .= "location /$kind/$end/$how {\n$pass\n"
				. 'client_body_buffer_size ' . ($how eq 'memory' ? '16m' : '8k') . ";\n"
				. ($how eq 'off' ? "proxy_request_buffering off;\n" : '')
				. "}\n";
		}
	}
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    client_max_body_size 32m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        $locations
    }
}

END

$t->run_daemon(\&server_daemon, port(8081), 2);
$t->run_daemon(\&server_daemon, port(8082), 0.2);
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

for my $case (@cases) {
	my @waiting = map { start($case) } 1 .. $clients;
	my @got = map { my $pipe = $_; local $/; scalar <$pipe> } @waiting;
	is("@got", join(' ', ('413 EARLY') x $clients), $case);
}

sub start {
	my ($case) = @_;

	pipe(my $out, my $in) or die "Can't create a pipe: $!\n";
	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		close $out;
		syswrite $in, ask("/$case");
		POSIX::_exit(0);
	}

	return $out;
}

sub ask {
	my ($uri) = @_;

	local $SIG{PIPE} = 'IGNORE';

	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or return 'no connection';

	$s->blocking(0);

	my $rest = "POST $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Content-Length: $size\r\n\r\n" . 'x' x $size;
	my ($got, $until) = ('', time() + 5);

	while (time() < $until && $got !~ /\r\n\r\n.*EARLY/s) {
		my ($r, $w) = IO::Select->select(IO::Select->new($s),
			length $rest ? IO::Select->new($s) : undef, undef, 0.5);

		if ($r && @$r) {
			my $n = $s->sysread($got, 65536, length $got);
			last if defined $n ? $n == 0 : !$!{EAGAIN};
		}

		if ($w && @$w) {
			my $n = $s->syswrite($rest, 65536);
			if (defined $n) { substr($rest, 0, $n, '') }
			elsif (!$!{EAGAIN}) { $rest = '' }
		}
	}

	my ($status) = $got =~ /^HTTP\/1\.1 (\d+)/ or return 'no answer';
	return $status . ($got =~ /EARLY/ ? ' EARLY' : '');
}

sub server_daemon {
	my ($port, $wait) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			answer($client, $wait);
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($client, $wait) = @_;

	$client->sysread(my $request, 1024) or return;

	$client->syswrite(frame(4, 0, 0, '') . frame(4, 1, 0, '')
		. frame(1, 4, 1, field(':status', '413')
			. field('content-type', 'application/grpc'))
		. frame(0, 1, 1, 'EARLY'));

	select undef, undef, undef, $wait;
}

sub frame {
	my ($type, $flags, $stream, $payload) = @_;
	return pack('CnCCN', 0, length $payload, $type, $flags, $stream) . $payload;
}

sub field {
	my ($name, $value) = @_;
	return "\0" . pack('C/a* C/a*', $name, $value);
}
