#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;
use POSIX qw/ WNOHANG /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/stream stream_return mail smtp/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen 127.0.0.71;
        return "port=$server_port";
    }
}

mail {
    auth_http http://127.0.0.1:%%PORT_8099%%/;

    server {
        listen 127.0.0.72;
        protocol smtp;
        server_name noport;
    }
}

END

$t->run();

my @stream = listening('127.0.0.71');
my @mail = listening('127.0.0.72');

is(scalar @stream, 1, 'stream: one socket');
ok(@stream && $stream[0] != 80 && $stream[0] > 1024, 'stream: ephemeral port');
is(@stream ? tcp_read('127.0.0.71', $stream[0]) : '', 'port=',
	'stream: served, server_port empty');

is(scalar @mail, 1, 'mail: one socket');
ok(@mail && $mail[0] != 80 && $mail[0] > 1024, 'mail: ephemeral port');
like(@mail ? tcp_read('127.0.0.72', $mail[0], 1) : '', qr/^220 noport /,
	'mail: served');

$t->stop();

like(check($t, "mail {\n    auth_http 127.0.0.1:%%PORT_8099%%;\n"
	. "    server {\n        listen 127.0.0.73;\n    }\n}\n"),
	qr/unknown mail protocol for server in .*test\.conf:\d+/,
	'mail: no protocol guessed from port 0');

like(check($t, "mail {\n    auth_http 127.0.0.1:%%PORT_8099%%;\n"
	. "    server {\n        listen [::1];\n        protocol imap;\n"
	. "    }\n}\nstream {\n    server {\n"
	. "        listen localhost;\n        return x;\n    }\n}\n"),
	qr/test is successful/, 'no port accepted');

like(check($t, "mail {\n    auth_http 127.0.0.1:%%PORT_8099%%;\n"
	. "    server {\n        listen 127.0.0.73;\n        protocol imap;\n"
	. "    }\n    server {\n        listen 127.0.0.73;\n"
	. "        protocol imap;\n    }\n}\n"),
	qr/duplicate "127\.0\.0\.73:0" address and port pair/,
	'mail: duplicate shows port 0');

###############################################################################

sub listening {
	my ($ip) = @_;
	my $hex = sprintf('%08X', unpack('V', pack('C4', split /\./, $ip)));
	open my $f, '<', '/proc/net/tcp' or return;
	my @ports;
	while (<$f>) {
		my (undef, $local, undef, $state) = split ' ';
		next unless defined $state && $state eq '0A';
		my ($a, $p) = split /:/, $local;
		push @ports, hex($p) if $a eq $hex;
	}
	return @ports;
}

sub tcp_read {
	my ($host, $port, $line) = @_;
	my $s = IO::Socket::IP->new(Proto => 'tcp', PeerAddr => "$host:$port")
		or return 'refused';
	if ($line) {
		my $r = <$s> // '';
		return $r;
	}
	local $/;
	return <$s> // '';
}

sub check {
	my ($n, $conf) = @_;
	my $d = $n->testdir();
	unlink "$d/test.err";
	$n->write_file_expand('test.conf', "%%TEST_GLOBALS%%\ndaemon off;\n"
		. "events {\n}\n" . $conf);

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	local $/;
	open my $f, '<', "$d/test.err" or return '';
	return <$f> // '';
}

###############################################################################
