#!/usr/bin/perl

use warnings;
use strict;

use POSIX ();
use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(10);

my $d = $t->testdir();
$t->write_file('error.log', '');
my $line = qr/^\d{4}\/\S+ \S+ \[emerg\] \d+#\d+: unknown directive "broken_one"/m;

write_conf($t, 'broken_one;');

is(finish(start($t, '-t')), 1, 'test, exit code');
like($t->read_file('err'), $line, 'test, message');
unlike($t->read_file('err'), qr/^\w+: \[emerg\]/m, 'test, message once');

is(finish(start($t)), 1, 'start, exit code');
like($t->read_file('err'), $line, 'start, message');
ok(!-e "$d/stderr", 'no file named stderr');

write_conf($t, '');

my $pid = start($t);
ok($t->waitforfile("$d/nginx.pid", $pid), 'started');

write_conf($t, 'broken_one;');
kill 'HUP', $pid;

for (1 .. 100) {
	last if $t->read_file('err') =~ $line;
	select undef, undef, undef, 0.1;
}

like($t->read_file('err'), $line, 'reload, message');
ok(!-e "$d/stderr", 'reload, no file named stderr');

kill 'QUIT', $pid;
is(finish($pid), 0, 'stopped');

sub write_conf {
	my ($t, $extra) = @_;

	$t->write_file_expand('nginx.conf', <<"EOF");

daemon off;
pid %%TESTDIR%%/nginx.pid;

$extra

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
    }
}

EOF
}

sub start {
	my ($t, @args) = @_;
	my $d = $t->testdir();

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', "$d/err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
			'-e', 'stderr', @args) or POSIX::_exit(127);
	}

	return $pid;
}

sub finish {
	my ($pid) = @_;
	waitpid($pid, 0);
	return $? >> 8;
}
