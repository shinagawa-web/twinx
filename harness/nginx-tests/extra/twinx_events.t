#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the events and thread pool
# directives of #765 (group B of #724, plan #736). Each row of the table below
# is one directive, where it is set (main or events) and what is checked for
# it. The same file runs on nginx and on twinx, and each response must be what
# nginx gives (status and body).
#
# thread_pool makes a pool that "aio threads=<pool>" reads files with; its row
# serves files from such a location, and from one that names the pool with a
# variable, which nginx looks up at run time. epoll_events,
# worker_aio_requests (with "aio on" in a location of its own) and
# accept_mutex_delay (with accept_mutex on) change nothing a client sees:
# their rows check that the answers are the same (no-ops). timer_resolution
# makes nginx update its clock only every interval, not after each event: with
# 60s, $msec and the Date header stay the same over a second, where without it
# they move on. It runs in a second run of its own, since it changes the clock
# of every answer.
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

my $t = Test::Nginx->new()->has(qw/http/);

# each row: the directive, where it is set (main or events), what is set
# there, and the check: "same" rows check the answers below, and a "clock"
# row runs nginx again with only that set and checks the clock

my @rows = (
	'thread_pool', 'main', 'thread_pool pool1 threads=2 max_queue=16;', 'same',
	'epoll_events', 'events', 'epoll_events 1;', 'same',
	'worker_aio_requests', 'events', 'worker_aio_requests 16;', 'same',
	'accept_mutex_delay', 'events',
		'accept_mutex on; accept_mutex_delay 100ms;', 'same',
	'timer_resolution', 'main', 'timer_resolution 60s;', 'clock',
);

my $large = join('', map { sprintf "%06d\n", $_ } 1 .. 20000);

# the requests of the "same" rows and nginx's answers: status and body;
# /pool/ reads with "aio threads=pool1", /var/ with "aio threads=$arg_pool",
# /aio/ with "aio on"

my @answers = (
	[ '/index.html', 200, 'index' ],
	[ '/pool/large.html', 200, $large ],
	[ '/pool/index.html', 200, 'index' ],
	[ '/pool/missing.html', 404, undef ],
	[ '/var/large.html?pool=pool1', 200, $large ],
	[ '/var/index.html?pool=pool1', 200, 'index' ],
	[ '/aio/large.html', 200, $large ],
	[ '/aio/index.html', 200, 'index' ],
);

my (%block, @clock) = (main => '', events => '');
for (my $n = 0; $n < @rows / 4; $n++) {
	my ($name, $where, $conf, $check) = @rows[4 * $n .. 4 * $n + 3];
	if ($check eq 'clock') {
		push @clock, [ $name, $conf ];
	} else {
		$block{$where} .= "$conf\n";
	}
}

for my $dir ('', 'pool/', 'var/', 'aio/') {
	mkdir $t->testdir() . "/$dir" if $dir;
	$t->write_file("${dir}index.html", 'index');
	$t->write_file("${dir}large.html", $large);
}

# per answer: status and body; the clock moving on without timer_resolution
# (msec and Date); per "clock" run: the clock kept (msec and Date) and the
# answers again
$t->plan(2 * @answers + 2 + @clock * (2 + 2 * @answers));

$t->write_file_expand('nginx.conf', conf($block{main}, $block{events}, ''));
$t->run();

###############################################################################

my %passed;

my $same = answers('thread_pool, epoll_events, worker_aio_requests,'
	. ' accept_mutex_delay');
$passed{$_} = $same for qw/ thread_pool epoll_events worker_aio_requests
	accept_mutex_delay /;

my ($msec, $date) = clock();
select undef, undef, undef, 1.2;
my ($msec2, $date2) = clock();
cmp_ok($msec2 - $msec, '>=', 1, 'no timer_resolution, msec moves on');
isnt($date2, $date, 'no timer_resolution, Date moves on');

for my $row (@clock) {
	my ($name, $conf) = @$row;
	$t->stop();
	$t->write_file_expand('nginx.conf', conf($conf, '', 'aio_off'));
	$t->run();

	($msec, $date) = clock();
	select undef, undef, undef, 1.2;
	($msec2, $date2) = clock();
	my $ok = is($msec2, $msec, "$name, msec kept");
	$ok &= is($date2, $date, "$name, Date kept");
	$ok &= answers($name);
	$passed{$name} = $ok;
}

my @names = map { $rows[4 * $_] } 0 .. @rows / 4 - 1;
diag("$_: " . ($passed{$_} ? 'done' : 'not done')) for @names;
diag("events: " . (grep { $_ } values %passed) . " of " . @names);

###############################################################################

# the configuration with what is set in main and in events; a run without the
# thread pool reads /pool/, /var/ and /aio/ without aio; a sub that names $t
# would keep it alive past the end of the tests, and its checks of error.log
# with it

sub conf {
	my ($main, $events, $plain) = @_;
	my $pool = $plain ? '' : 'aio threads=pool1;';
	my $var = $plain ? '' : 'aio threads=$arg_pool;';
	my $aio = $plain ? '' : 'aio on;';

	return <<"END";

%%TEST_GLOBALS%%

daemon off;

$main
events {
$events
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location = /msec { return 200 \$msec; }
        location /pool/ { $pool }
        location /var/ { $var }
        location /aio/ { $aio }
    }
}

END
}

sub clock {
	my $r = http_get('/msec') // '';
	my $msec = $r =~ /\x0d\x0a\x0d\x0a([\d.]+)$/ ? $1 : 0;
	my $date = $r =~ /^Date: (.*)\x0d$/m ? $1 : '';
	return ($msec, $date);
}

sub answers {
	my ($what) = @_;
	my $ok = 1;
	for my $answer (@answers) {
		my ($uri, $status, $body) = @$answer;
		my $r = http_get($uri) // '';
		$ok &= like($r, qr/^HTTP\/1\.1 $status /, "$what, $uri, status");
		if (defined $body) {
			$ok &= ok(substr($r, index($r, "\x0d\x0a\x0d\x0a") + 4) eq $body,
				"$what, $uri, body");
		} else {
			$ok &= like($r, qr/\x0d\x0a\x0d\x0a.*$status/s, "$what, $uri, body");
		}
	}
	return $ok;
}

###############################################################################
