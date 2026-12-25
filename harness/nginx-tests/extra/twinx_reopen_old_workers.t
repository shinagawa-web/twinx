#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(6);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon on;
worker_processes 1;

error_log %%TESTDIR%%/signal.log notice;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format line '$uri $pid';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        access_log %%TESTDIR%%/access.log line;

        location / {
            return 200 "pid $pid";
        }
    }
}

END

$t->run();

for my $signal ('HUP', 'WINCH') {
	my $worker = worker();
	my $s = http("GET /$signal HTTP/1.0\r\n", start => 1);
	select undef, undef, undef, 0.3;

	kill $signal, master($t);
	wait_line($t, 'signal.log', qr/SIG$signal\) received/);
	if ($signal eq 'HUP') {
		for (1 .. 100) {
			last if worker() != $worker;
			select undef, undef, undef, 0.05;
		}
	}
	select undef, undef, undef, 0.5;

	rename($t->testdir() . "/$_", $t->testdir() . "/$_.$signal")
		for 'access.log', 'signal.log';
	kill 'USR1', master($t);
	wait_line($t, "signal.log.$signal", qr/ $worker#\d+: reopening logs$/m);
	select undef, undef, undef, 0.3;

	like(http("Host: localhost\r\n\r\n", socket => $s), qr/pid $worker$/,
		"$signal, last request answered by the old worker");
	ok(wait_line($t, 'access.log', qr!^/$signal $worker$!m),
		"$signal, last request in the new file");
	unlike(slurp($t, "access.log.$signal"), qr!^/$signal !m,
		"$signal, last request not in the renamed file");
}

$t->stop();

sub worker {
	my ($pid) = (http_get('/') // '') =~ /pid (\d+)$/;
	return $pid // 0;
}

sub master {
	my ($t) = @_;
	my $pid = $t->read_file('nginx.pid');
	chomp $pid;
	return $pid;
}

sub slurp {
	my ($t, $name) = @_;
	open my $fh, '<', $t->testdir() . "/$name" or return '';
	local $/;
	return <$fh> // '';
}

sub wait_line {
	my ($t, $name, $re) = @_;

	for (1 .. 100) {
		return 1 if slurp($t, $name) =~ $re;
		select undef, undef, undef, 0.05;
	}

	return 0;
}
