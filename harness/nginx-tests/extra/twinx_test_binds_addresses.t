#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http stream mail imap unix/)->plan(27);
my $d = $t->testdir();

my $http = "http { %%TEST_GLOBALS_HTTP%% server { listen ADDR; } }\n";
my $stream = "stream { %%TEST_GLOBALS_STREAM%% server { listen ADDR; return x; } }\n";
my $mail = "mail { auth_http 127.0.0.1:%%PORT_8089%%; "
	. "server { listen ADDR; protocol imap; } }\n";
my $p = port(8081);
my $u = port(8982, udp => 1);

for (['http', $http], ['stream', $stream], ['mail', $mail]) {
	my ($name, $block) = @$_;

	refused($t, "$name address", $block, "192.0.2.1:$p",
		qr/99: Cannot assign requested address/);
	refused($t, "$name unix", $block, "unix:$d/missing/s.sock",
		qr/2: No such file or directory/);

	my ($code) = tested($t, $block, "unix:$d/$name.sock");
	is($code, 0, "$name unix free");
	ok(!-e "$d/$name.sock", "$name unix leaves no file");
}

refused($t, 'stream udp', $stream, "192.0.2.1:$u udp",
	qr/99: Cannot assign requested address/);

my $busy = IO::Socket::INET->new(Proto => 'tcp', Listen => 5,
	LocalAddr => "127.0.0.1:$p") or die "Can't listen: $!\n";
accepted($t, 'address in use', $http, "127.0.0.1:$p");

my $udp = IO::Socket::INET->new(Proto => 'udp', LocalAddr => "127.0.0.1:$u")
	or die "Can't bind: $!\n";
accepted($t, 'udp address in use', $stream, "127.0.0.1:$u udp");

close $busy;
close $udp;

$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\n"
	. "events {\n}\n"
	. ($http =~ s/ADDR/127.0.0.1:$p; listen unix:$d\/run.sock/r)
	. ($stream =~ s/ADDR/127.0.0.1:$u udp/r));
unlink "$d/nginx.pid";
$t->run();

my ($code, $out) = run_test($t, 'nginx.conf');
is($code, 0, 'running with the same file');
unlike($out, qr/bind\(\)/, 'running with the same file, no message');
ok(-S "$d/run.sock", 'running, socket file kept');

###############################################################################

sub refused {
	my ($n, $name, $block, $addr, $reason) = @_;
	my ($status, $text) = tested($n, $block, $addr);
	my $shown = $addr =~ s/ udp$//r;
	is($status, 1, "$name refused");
	like($text, qr/\[emerg\] bind\(\) to \Q$shown\E failed \($reason\)/,
		"$name message");
}

sub accepted {
	my ($n, $name, $block, $addr) = @_;
	my ($status, $text) = tested($n, $block, $addr);
	is($status, 0, $name);
	unlike($text, qr/bind\(\)/, "$name, no message");
}

sub tested {
	my ($n, $block, $addr) = @_;
	$n->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n"
		. "events {\n}\n" . ($block =~ s/ADDR/$addr/r));
	return run_test($n, 'test.conf');
}

sub run_test {
	my ($n, $file) = @_;
	my $dir = $n->testdir();
	my $text = `$Test::Nginx::NGINX -t -p $dir/ -c $file -e test.log 2>&1`;
	return ($? >> 8, $text);
}

###############################################################################
