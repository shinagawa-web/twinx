#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;
use POSIX qw/ WNOHANG /;
use Time::HiRes qw/ time sleep /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(10);

$t->write_file_expand('retry.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
error_log retry.log notice;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen 127.0.0.1:8081;
        return 200 "ok";
    }
}

END

my $d = $t->testdir();

my $holder = hold();
my $start = time();
my $pid = server($d);
my $status = finish($pid, 15);
my $elapsed = time() - $start;
undef $holder;
my $log = slurp("$d/retry.log");

my $emerg = () = $log =~ /\[emerg\] .*bind\(\) to 127\.0\.0\.1:\d+ failed \(98: Address already in use\)/g;
my $notice = () = $log =~ /\[notice\] .*try again to bind\(\) after 500ms/g;
is($emerg, 5, 'held: five bind() failures');
is($notice, 5, 'held: five retry notices');
like($log, qr/\[emerg\] .*still could not bind\(\)/, 'held: still could not bind()');
ok(defined $status && $status != 0, 'held: exits with failure');
ok($elapsed >= 2.4, 'held: waits 500ms between tries');

unlink "$d/retry.log";
$holder = hold();
$pid = server($d);
sleep(1);
undef $holder;
my $up = answers($pid, 10);
kill 'TERM', $pid;
waitpid($pid, 0);
$log = slurp("$d/retry.log");

ok($up, 'released: server starts');
like($log, qr/\[emerg\] .*bind\(\) to 127\.0\.0\.1:\d+ failed \(98: Address already in use\)/,
	'released: bind() failure logged');
like($log, qr/\[notice\] .*try again to bind\(\) after 500ms/, 'released: retry notice logged');

unlink "$d/retry.log";
$holder = hold();
my $out = `$Test::Nginx::NGINX -t -p $d/ -c retry.conf -e retry.err 2>&1`;
my $code = $? >> 8;
undef $holder;

is($code, 0, 'test config: port in use ignored');
unlike($out . slurp("$d/retry.log"), qr/bind\(\) to 127\.0\.0\.1:\d+ failed/, 'test config: no bind() failure');

###############################################################################

sub hold {
	my $s = IO::Socket::IP->new(Proto => 'tcp', LocalHost => '127.0.0.1',
		LocalPort => port(8081), Listen => 5, ReuseAddr => 1)
		or die "Can't hold port: $!\n";
	return $s;
}

sub server {
	my ($dir) = @_;
	my $p = fork();
	die "Unable to fork(): $!\n" unless defined $p;
	if ($p == 0) {
		open STDERR, '>', "$dir/retry.err";
		exec($Test::Nginx::NGINX, '-p', "$dir/", '-c', 'retry.conf', '-e', 'retry.log')
			or POSIX::_exit(1);
	}
	return $p;
}

sub finish {
	my ($p, $limit) = @_;
	my $until = time() + $limit;
	while (time() < $until) {
		return $? >> 8 if waitpid($p, WNOHANG) == $p;
		sleep(0.05);
	}
	kill 'KILL', $p;
	waitpid($p, 0);
	return undef;
}

sub answers {
	my ($p, $limit) = @_;
	my $until = time() + $limit;
	while (time() < $until) {
		return 0 if waitpid($p, WNOHANG) == $p;
		my $s = IO::Socket::IP->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port(8081));
		if ($s) {
			print $s "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n";
			local $/;
			my $r = <$s> // '';
			return 1 if $r =~ /\r\n\r\nok$/;
		}
		sleep(0.05);
	}
	return 0;
}

sub slurp {
	my ($f) = @_;
	open my $fh, '<', $f or return '';
	local $/;
	return <$fh> // '';
}
