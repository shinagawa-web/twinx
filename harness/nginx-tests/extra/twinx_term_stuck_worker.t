#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use POSIX qw/ WNOHANG /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(4);

$t->todo_alerts();

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 1;

error_log %%TESTDIR%%/signal.log notice;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
    }
}

END

for my $signal (qw/TERM INT/) {
	my ($ended, $log) = stop_with_stuck_worker($t, $signal);

	ok($ended, "SIG$signal, the master ends with a stopped worker");
	like($log, qr/exited on signal 9/, "SIG$signal, the stopped worker is killed");
}

sub stop_with_stuck_worker {
	my ($t, $signal) = @_;
	my $d = $t->testdir();

	unlink "$d/signal.log";

	my $master = fork();
	die "Unable to fork(): $!\n" unless defined $master;

	if ($master == 0) {
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
			'-e', 'error.log')
			or POSIX::_exit(1);
	}

	$t->waitforfile("$d/nginx.pid", $master);
	$t->waitforsocket('127.0.0.1:' . port(8080));

	my $worker;
	for (1 .. 50) {
		($worker) = $t->read_file('signal.log')
			=~ /start worker process (\d+)$/m;
		last if $worker;
		select undef, undef, undef, 0.1;
	}

	kill 'STOP', $worker if $worker;
	kill $signal, $master;

	my $ended;
	for (1 .. 80) {
		$ended = waitpid($master, WNOHANG) == $master;
		last if $ended;
		select undef, undef, undef, 0.1;
	}

	kill 'KILL', $worker if $worker && !$ended;
	kill 'CONT', $worker if $worker && !$ended;

	if (!$ended) {
		kill 'KILL', $master;
		waitpid($master, 0);
	}

	return ($ended, $t->read_file('signal.log'));
}
