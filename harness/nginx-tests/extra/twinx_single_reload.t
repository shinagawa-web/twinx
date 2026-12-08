#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Socket::INET;
use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http/)->plan(13);

my $conf = <<'END';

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
            return 200 "ANSWER";
        }
    }
}

END

(my $first = $conf) =~ s/ANSWER/a/;
(my $second = $conf) =~ s/ANSWER/b/;
$second =~ s/(listen\s+127\.0\.0\.1:8080;)/$1\n        listen       127.0.0.1:8081;/;
(my $broken = $conf) =~ s/return 200 "ANSWER";/return 200 "c"; no_such_directive;/;

$t->write_file_expand('nginx.conf', $first);

my $d = $t->testdir();
my $log = "$d/single.log";
my $me = $$;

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

wait_answer('a');
like(http_get('/'), qr/\x0d\x0aa$/, 'answer before reload');

$t->write_file_expand('nginx.conf', $second);
kill 'HUP', $pid;
ok(wait_count($log, qr/\[notice\] $pid#\d+: reconfiguring$/m, 1), 'reconfiguring line');
select undef, undef, undef, 0.2;
ok(1, 'probe 8080 after reload: ' . probe(8080));
ok(1, 'probe 8081 after reload: ' . probe(8081));
ok(1, 'probe 8080 again: ' . probe(8080));
like(http_get('/'), qr/\x0d\x0aa$/, 'old listeners keep the old config after reload');

$t->write_file_expand('nginx.conf', $broken);
kill 'HUP', $pid;
ok(wait_count($log, qr/\[notice\] $pid#\d+: reconfiguring$/m, 2), 'second reconfiguring line');
ok(wait_count($log, qr/\[emerg\] $pid#\d+: unknown directive "no_such_directive" in /m, 1),
	'broken config emerg line');
like(http_get('/'), qr/\x0d\x0aa$/, 'old config kept after broken reload');

for my $f ($log, "$d/error.log") {
	(my $x = slurp($f)) =~ s/([^\x20-\x7e])/sprintf('\\x%02x', ord $1)/ge;
	$x =~ s/\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d //g;
	ok(1, "log $f: " . substr($x, -1500));
}

kill 'QUIT', $pid;

for (1 .. 500) {
	last if waitpid($pid, WNOHANG) != 0;
	select undef, undef, undef, 0.01;
}

like(slurp($log), qr/\[notice\] $pid#\d+: exit\n\z/, 'exit after QUIT');

sub probe {
	my ($n) = @_;
	my $s = IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($n))
		or return "connect error: $!";
	my $w = $s->syswrite("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n");
	my $werr = defined $w ? "wrote $w" : "write error: $!";
	my $got = '';
	my $res;
	eval {
		local $SIG{ALRM} = sub { die "timeout\n" };
		alarm(2);
		while (1) {
			my $k = $s->sysread(my $buf, 4096);
			if (!defined $k) { $res = "read error: $!"; last; }
			if ($k == 0) { $res = 'eof'; last; }
			$got .= $buf;
		}
		alarm(0);
	};
	alarm(0);
	$res = 'timeout' if $@;
	$got =~ s/([^\x20-\x7e])/sprintf('\\x%02x', ord $1)/ge;
	return "$werr; $res; " . length($got) . " bytes [" . substr($got, 0, 300) . "]";
}

sub wait_answer {
	my ($want) = @_;

	for (1 .. 200) {
		my $r = http_get('/');
		return if defined $r && $r =~ /\x0d\x0a\Q$want\E$/;
		select undef, undef, undef, 0.02;
	}
}

sub slurp {
	my ($file) = @_;
	open my $fh, '<', $file or return '';
	local $/;
	my $text = <$fh>;
	close $fh;
	return $text;
}

sub wait_count {
	my ($file, $re, $count) = @_;

	for (1 .. 500) {
		my @got = slurp($file) =~ /$re/g;
		return 1 if @got >= $count;
		select undef, undef, undef, 0.01;
	}

	return 0;
}
