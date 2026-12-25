#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'RLIMIT_NPROC does not hold for root') if $> == 0;
plan(skip_all => 'no prlimit') if system('prlimit --version >/dev/null 2>&1');

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(9);

$t->write_file_expand('nginx.conf', conf('one'));
$t->run();
$t->todo_alerts();

my $master = $t->read_file('nginx.pid');
chomp $master;

my $s = http("GET / HTTP/1.0\r\n", start => 1);
select undef, undef, undef, 0.3;

my $limit = limit($master, 1);
$t->write_file_expand('nginx.conf', conf('two'));
kill 'HUP', $master;

ok(logged($t, qr/\[alert\] \d+#\d+: fork\(\) failed.* \(11: /, 2),
	'fork() failed for each worker at alert');
select undef, undef, undef, 0.5;
ok(kill(0, $master), 'the master is alive');
like(http("\r\n", socket => $s), qr/one \d+$/,
	'an old worker answers a request it was reading');

limit($master, $limit);
kill 'HUP', $master;

like(answer(qr/two \d+$/), qr/two \d+$/,
	'the next reload brings the new configuration');

my ($pid) = answer(qr/two \d+$/) =~ /two (\d+)$/;
limit($master, 1);
kill 'KILL', $pid;

ok(logged($t, qr/\[alert\] \d+#\d+: could not respawn worker process/, 1),
	'could not respawn worker process at alert');
ok(kill(0, $master), 'the master is alive after a worker died');
like(answer(qr/two \d+$/), qr/two (?!$pid$)\d+$/, 'the other worker answers');

limit($master, $limit);
my $before = count($t, qr/start worker process \d+/);
kill 'CHLD', $master;

ok(logged($t, qr/start worker process \d+/, $before + 1),
	'the lost worker is started at the next SIGCHLD');
like(answer(qr/two \d+$/), qr/two \d+$/, 'answered after it');

sub conf {
	my ($text) = @_;
	return <<"EOF";

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 "$text \$pid";
    }
}

EOF
}

sub limit {
	my ($pid, $n) = @_;
	my $was = `prlimit --pid $pid --nproc --noheadings --raw -o SOFT`;
	chomp $was;
	system("prlimit --pid $pid --nproc=$n:") == 0 or die "prlimit failed";
	return $was;
}

sub count {
	my ($t, $re) = @_;
	my $n = () = $t->read_file('error.log') =~ /$re/g;
	return $n;
}

sub logged {
	my ($t, $re, $n) = @_;
	for (1 .. 50) {
		return 1 if count($t, $re) >= $n;
		select undef, undef, undef, 0.1;
	}
	return 0;
}

sub answer {
	my ($re) = @_;
	my $r;
	for (1 .. 50) {
		$r = http_get('/') || '';
		last if $r =~ $re;
		select undef, undef, undef, 0.1;
	}
	return $r;
}
