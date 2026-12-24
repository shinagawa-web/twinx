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
use Socket qw/ SOL_SOCKET SO_RCVBUF /;

my $size = 12_000_000;
my @kinds = qw/proxy ssl scgi uwsgi fastcgi split/;
my @cases = map { my $k = $_; map { my $e = $_; map { "$k/$e/$_" } qw/on off/ }
	$k eq 'split' ? 'whole' : qw/hold close/ } @kinds;

my $t = Test::Nginx->new()
	->has(qw/http http_ssl proxy scgi uwsgi fastcgi socket_ssl/)
	->has_daemon('openssl')->plan(scalar @cases);

my %port = (proxy => 8081, ssl => 8082, scgi => 8083, uwsgi => 8084, fastcgi => 8085,
	split => 8086);
my $locations = '';

for my $kind (@kinds) {
	my $module = $kind =~ /ssl|split/ ? 'proxy' : $kind;
	my $scheme = $kind eq 'ssl' ? 'https://' : $module eq 'proxy' ? 'http://' : '';

	for my $buffering (qw/on off/) {
		$locations .= "location ~ ^/$kind/\\w+/$buffering\$ {\n"
			. "${module}_pass ${scheme}127.0.0.1:$port{$kind};\n"
			. "${module}_request_buffering $buffering;\n"
			. ($module eq 'proxy' ? "proxy_http_version 1.1;\n"
				: "${module}_param REQUEST_URI \$request_uri;\n")
			. ($kind eq 'fastcgi' ? "fastcgi_keep_conn on;\n" : '')
			. "}\n";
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

$t->write_file('openssl.conf', <<EOF2);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF2

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->run_daemon(\&server_daemon, $_, port($port{$_})) for @kinds;
$t->run();
$t->waitforsocket('127.0.0.1:' . port($port{$_})) for @kinds;

my @waiting = map { start($_) } @cases;

for my $case (@cases) {
	my $pipe = shift @waiting;
	my $got = do { local $/; <$pipe> };
	is($got, $case =~ /split/ ? "200 $size" : '413 EARLY', $case);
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
	my ($got, $until) = ('', time() + 10);

	while (time() < $until && $got !~ /\r\n\r\n.{5}/s) {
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

	return $got =~ /^HTTP\/1\.1 (\d+) .*?\r\n\r\n(.*)$/s ? "$1 $2" : 'no answer';
}

sub server_daemon {
	my ($kind, $port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	setsockopt($server, SOL_SOCKET, SO_RCVBUF, 4096) if $kind ne 'split';

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		die "Unable to fork(): $!\n" unless defined $pid;

		if ($pid == 0) {
			close $server;
			answer($kind, $client);
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($kind, $client) = @_;

	if ($kind eq 'ssl') {
		$client = IO::Socket::SSL->start_SSL($client,
			SSL_server => 1,
			SSL_cert_file => "$d/localhost.crt",
			SSL_key_file => "$d/localhost.key"
		)
			or return;
	}

	$client->sysread(my $request, 1024) or return;
	my ($end) = $request =~ m!/$kind/(\w+)/!;

	return split_answer($client, $request) if $kind eq 'split';

	my $head = "Content-Length: 5\r\n\r\nEARLY";

	$client->syswrite($kind =~ /proxy|ssl|uwsgi/ ? "HTTP/1.1 413 Early\r\n$head"
		: $kind eq 'scgi' ? "Status: 413 Early\r\n$head"
		: fastcgi_answer("Status: 413 Early\r\n$head"));

	select undef, undef, undef, $end eq 'hold' ? 2 : 0.2;
}

sub split_answer {
	my ($client, $request) = @_;

	$request =~ s/^.*?\r\n\r\n//s;
	my $n = length $request;

	$client->syswrite("HTTP/1.1 200 OK\r\n");

	while ($n < $size) {
		$n += $client->sysread(my $buf, 65536) || return;
	}

	$client->syswrite('Content-Length: ' . length($n) . "\r\n\r\n$n");
}

sub fastcgi_answer {
	my ($text) = @_;

	return pack('CCnnCC', 1, 6, 1, length $text, 0, 0) . $text
		. pack('CCnnCC', 1, 6, 1, 0, 0, 0)
		. pack('CCnnCCx8', 1, 3, 1, 8, 0, 0);
}
