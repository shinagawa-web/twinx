#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http/)->plan(9);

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

        location / {
            return 200 "ok";
        }
    }
}

END

$t->write_file_expand('single.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
master_process off;

error_log %%TESTDIR%%/single.log notice;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "ok";
        }
    }
}

END

$t->run();

my $d = $t->testdir();
my $log = "$d/signal.log";
my $me = $$;
my $master = $t->read_file('nginx.pid');
chomp $master;

my ($worker) = wait_capture($log, qr/\[notice\] $master#\d+: start worker process (\d+)$/m);
ok($worker, 'worker start line');

ok($worker && kill('HUP', $worker)
	&& wait_line($log, qr/\[notice\] $worker#\d+: signal 1 \(SIGHUP\) received from $me, ignoring$/m),
	'worker HUP line');

ok($worker && kill('USR1', $worker)
	&& wait_line($log, qr/\[notice\] $worker#\d+: signal 10 \(SIGUSR1\) received from $me, reopening logs$/m),
	'worker USR1 line');

ok($worker && kill('QUIT', $worker)
	&& wait_line($log, qr/\[notice\] $worker#\d+: signal 3 \(SIGQUIT\) received from $me, shutting down$/m),
	'worker QUIT line');
ok($worker
	&& wait_line($log, qr/\[notice\] $master#\d+: worker process $worker exited with code 0$/m),
	'worker exited');

$t->stop();

unlike(slurp($log), qr/received from $master\b/, 'no line for signals from the master');

my $single = "$d/single.log";

my $pid = fork();
die "Unable to fork(): $!\n" unless defined $pid;

if ($pid == 0) {
	open STDERR, '>', '/dev/null';
	exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'single.conf', '-e', 'error.log')
		or POSIX::_exit(1);
}

for (1 .. 500) {
	last if -s "$d/nginx.pid";
	select undef, undef, undef, 0.01;
}

select undef, undef, undef, 0.2;
kill 'USR1', $pid;
ok(wait_line($single, qr/\[notice\] $pid#\d+: signal 10 \(SIGUSR1\) received from $me, reopening logs$/m),
	'single USR1 line');

kill 'QUIT', $pid;

for (1 .. 500) {
	last if waitpid($pid, WNOHANG) != 0;
	select undef, undef, undef, 0.01;
}

my $text = slurp($single);
like($text, qr/\[notice\] $pid#\d+: signal 3 \(SIGQUIT\) received from $me, shutting down$/m,
	'single QUIT line');
like($text, qr/SIGQUIT\) received from $me, shutting down\n(?:.*\n)*.*\[notice\] $pid#\d+: exit\n\z/,
	'single exit last after QUIT');

sub slurp {
	my ($file) = @_;
	open my $fh, '<', $file or return '';
	local $/;
	my $text = <$fh>;
	close $fh;
	return $text;
}

sub wait_line {
	my ($file, $re) = @_;

	for (1 .. 500) {
		return 1 if slurp($file) =~ $re;
		select undef, undef, undef, 0.01;
	}

	return 0;
}

sub wait_capture {
	my ($file, $re) = @_;

	for (1 .. 500) {
		my @got = slurp($file) =~ $re;
		return @got if @got;
		select undef, undef, undef, 0.01;
	}

	return ();
}
