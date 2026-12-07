#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

my @rows = (
	'thread_pool', 'main', 'thread_pool pool1 threads=2 max_queue=16;', 'same',
	'epoll_events', 'events', 'epoll_events 1;', 'same',
	'worker_aio_requests', 'events', 'worker_aio_requests 16;', 'same',
	'accept_mutex_delay', 'events',
		'accept_mutex on; accept_mutex_delay 100ms;', 'same',
	'timer_resolution', 'main', 'timer_resolution 60s;', 'clock',
);

my $large = join('', map { sprintf "%06d\n", $_ } 1 .. 20000);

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

$t->plan(2 * @answers + 2 + @clock * (2 + 2 * @answers));

$t->write_file_expand('nginx.conf', conf($block{main}, $block{events}, ''));
$t->run();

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
