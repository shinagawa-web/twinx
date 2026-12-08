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

my $t = Test::Nginx->new()->has(qw/http/)->plan(15);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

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

$t->run();

my $d = $t->testdir();
my $log = "$d/signal.log";
my $me = $$;
my $master = $t->read_file('nginx.pid');
chomp $master;

kill 'HUP', $master;
ok(wait_line($log, qr/\[notice\] $master#\d+: signal 1 \(SIGHUP\) received from $me, reconfiguring$/m),
	'HUP line');
ok(wait_line($log, qr/\[notice\] $master#\d+: reconfiguring$/m), 'reconfiguring');

kill 'USR1', $master;
ok(wait_line($log, qr/\[notice\] $master#\d+: signal 10 \(SIGUSR1\) received from $me, reopening logs$/m),
	'USR1 line');
ok(wait_line($log, qr/\[notice\] $master#\d+: reopening logs$/m), 'reopening logs');

kill 'USR2', $master;
ok(wait_line($log, qr/\[notice\] $master#\d+: signal 12 \(SIGUSR2\) received from $me, ignoring$/m),
	'USR2 ignored line');
ok(wait_line($log, qr/\[crit\] $master#\d+: the changing binary signal is ignored: you should shutdown or terminate before either old or new binary's process$/m),
	'USR2 ignored crit');
unlike(slurp($log), qr/$master#\d+: changing binary$/m, 'no changing binary');

$t->stop();

my $text = slurp($log);
like($text, qr/\[notice\] $master#\d+: signal 3 \(SIGQUIT\) received from $me, shutting down$/m,
	'QUIT line');
like($text, qr/\[notice\] $master#\d+: signal 17 \(SIGCHLD\) received from \d+$/m, 'CHLD line');
like($text, qr/\[notice\] $master#\d+: worker process \d+ exited with code 0$/m, 'worker exited');
like($text, qr/\[notice\] $master#\d+: exit$/m, 'exit after QUIT');
like($text, qr/SIGQUIT\) received from $me, shutting down\n(?:.*\n)*.*\[notice\] $master#\d+: exit\n\z/,
	'exit last after QUIT');

my $pid = fork();
die "Unable to fork(): $!\n" unless defined $pid;

if ($pid == 0) {
	open STDERR, '>', '/dev/null';
	exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
		or POSIX::_exit(1);
}

for (1 .. 500) {
	last if -s "$d/nginx.pid";
	select undef, undef, undef, 0.01;
}

select undef, undef, undef, 0.2;
kill 'TERM', $pid;

for (1 .. 500) {
	last if waitpid($pid, WNOHANG) != 0;
	select undef, undef, undef, 0.01;
}

$text = slurp($log);
like($text, qr/\[notice\] $pid#\d+: signal 15 \(SIGTERM\) received from $me, exiting$/m,
	'TERM line');
like($text, qr/\[notice\] $pid#\d+: exit$/m, 'exit after TERM');
like($text, qr/SIGTERM\) received from $me, exiting\n(?:.*\n)*.*\[notice\] $pid#\d+: exit\n\z/,
	'exit last after TERM');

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
