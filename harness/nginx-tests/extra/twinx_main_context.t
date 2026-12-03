#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the main context
# directives of #764 (group B of #724, plan #736). Each row of the table below
# is one directive, set before the events block, and what is checked for it.
# The same file runs on nginx and on twinx, and each response must be what
# nginx gives (status and body).
#
# worker_priority and worker_rlimit_core change the worker process that
# answers: its pid comes from $pid, and the test reads its nice value and its
# core file limit from /proc. master_process off leaves one process, so $pid
# is the pid in the pid file; it is set in a second run of its own, since
# without a master nginx sets no worker priority or limits. lock_file,
# debug_points and pcre_jit change nothing a client sees on a system with
# atomic operations, PCRE2 and no internal errors: their rows check that the
# answers are the same (no-ops), and that nginx makes no lock file.
# load_module has no row: twinx cannot load nginx's dynamic modules (#764).
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc') unless -e "/proc/$$/stat";

my $t = Test::Nginx->new()->has(qw/http rewrite/);

# each row: the directive, what is set in main, and the check: "worker"
# rows check the worker process, "same" rows the answers below, and a
# "single" row runs nginx again with only that set

my @rows = (
	'worker_priority', 'worker_priority 10;', 'worker',
	'worker_rlimit_core', 'worker_rlimit_core 1m;', 'worker',
	'lock_file', 'lock_file %%TESTDIR%%/nginx.lock;', 'same',
	'debug_points', 'debug_points abort;', 'same',
	'pcre_jit', 'pcre_jit on;', 'same',
	'master_process', 'master_process off;', 'single',
);

# the requests of the "same" rows and nginx's answers: status and body

my @answers = (
	[ '/index.html', 200, 'index' ],
	[ '/re/abc', 200, 'abc' ],
	[ '/re/a-b', 404, undef ],
	[ '/missing.html', 404, undef ],
);

my ($main, @single) = ('');
for (my $n = 0; $n < @rows / 3; $n++) {
	my ($name, $conf, $check) = @rows[3 * $n .. 3 * $n + 2];
	if ($check eq 'single') {
		push @single, [ $name, $conf ];
	} else {
		$main .= "$conf\n";
	}
}

$t->write_file('index.html', 'index');

# per "same" answer: status and body; the worker's pid and the master's,
# nice value, core file limit and no lock file; per "single" run: the pid
# and the answers again
$t->plan(2 * @answers + 4 + @single * (1 + 2 * @answers));

$t->write_file_expand('nginx.conf', conf($main));
$t->run();

###############################################################################

my %passed;

my $pid = http_get('/pid') =~ /\x0d\x0a\x0d\x0a(\d+)$/ ? $1 : 0;
my $master = $t->read_file('nginx.pid') =~ /(\d+)/ ? $1 : -1;

ok($pid && $pid != $master, 'master_process on, worker is not the master');

my @stat = split ' ', (read_proc("$pid/stat") =~ /\)\s+(.*)/s ? $1 : '');
$passed{worker_priority} = is($stat[16], 10, 'worker_priority, nice');

$passed{worker_rlimit_core} = like(read_proc("$pid/limits"),
	qr/^Max core file size\s+1048576\s+1048576\s+bytes/m,
	'worker_rlimit_core, limit');

my $same = ok(!-e $t->testdir() . '/nginx.lock', 'lock_file, no file made');
$same &= answers('lock_file, debug_points, pcre_jit');
$passed{$_} = $same for qw/ lock_file debug_points pcre_jit /;

for my $row (@single) {
	my ($name, $conf) = @$row;
	$t->stop();
	$t->write_file_expand('nginx.conf', conf($conf));
	$t->run();

	$pid = http_get('/pid') =~ /\x0d\x0a\x0d\x0a(\d+)$/ ? $1 : 0;
	$master = $t->read_file('nginx.pid') =~ /(\d+)/ ? $1 : -1;
	my $ok = is($pid, $master, "$name, one process");
	$ok &= answers($name);
	$passed{$name} = $ok;
}

my @names = map { $rows[3 * $_] } 0 .. @rows / 3 - 1;
diag("$_: " . ($passed{$_} ? 'done' : 'not done')) for @names;
diag("main context: " . (grep { $_ } values %passed) . " of " . @names);

###############################################################################

# the configuration with what is set in main; a sub that names $t would keep
# it alive past the end of the tests, and its checks of error.log with it

sub conf {
	my ($main) = @_;

	return <<"END";

%%TEST_GLOBALS%%

daemon off;

$main
events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location = /pid { return 200 \$pid; }
        location ~ ^/re/(\\w+)\$ { return 200 \$1; }
    }
}

END
}

sub answers {
	my ($what) = @_;
	my $ok = 1;
	for my $answer (@answers) {
		my ($uri, $status, $body) = @$answer;
		my $r = http_get($uri) // '';
		$ok &= like($r, qr/^HTTP\/1\.1 $status /, "$what, $uri, status");
		if (defined $body) {
			$ok &= like($r, qr/\x0d\x0a\x0d\x0a\Q$body\E$/, "$what, $uri, body");
		} else {
			$ok &= like($r, qr/\x0d\x0a\x0d\x0a.*$status/s, "$what, $uri, body");
		}
	}
	return $ok;
}

sub read_proc {
	my ($name) = @_;
	open my $fh, '<', "/proc/$name" or return '';
	local $/;
	return <$fh>;
}

###############################################################################
