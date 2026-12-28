#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;
use Time::HiRes qw/ time /;

use IO::Socket::INET;

my $t = Test::Nginx->new()->has(qw/http scgi/);

my $big = 10000000;
my $numbers = join '', map { sprintf "%09d\n", $_ } 1 .. $big / 10;

my @rows = (
	[ 'scgi_buffer_size', '', 'h=10000', 502 ],
	[ 'scgi_buffer_size', 'scgi_buffer_size 1k;', 'h=2000', 502 ],
	[ 'scgi_buffer_size', 'scgi_buffer_size 12k;', 'h=10000', 200 ],
	[ 'scgi_buffers', 'scgi_buffers 4 4k;', "b=$big", 200, 1 ],
	[ 'scgi_buffers', 'scgi_buffers 4096 4k;', "b=$big", 200, 0 ],
	[ 'scgi_max_temp_file_size',
		'scgi_buffers 4 4k; scgi_max_temp_file_size 0;',
		"b=$big", 200, 0 ],
	[ 'scgi_temp_path',
		'scgi_buffers 4 4k; scgi_temp_path %%TESTDIR%%/scgi_temp_744 1 2;',
		"b=$big", 200, 1 ],
	[ 'scgi_limit_rate', 'scgi_limit_rate 40k;', 'b=100000', 200,
		undef, 1 ],
	[ 'scgi_limit_rate', '', 'b=100000', 200, undef, 0 ],
);

my @conf = (
	[ 'scgi_buffers of one buffer', 'scgi_buffers 1 4k;', 'refused' ],
	[ 'scgi_buffers of two buffers', 'scgi_buffers 2 4k;'
		. ' scgi_busy_buffers_size 4k;', 'accepted' ],
	[ 'scgi_buffer_size whose default busy size is too large',
		'scgi_buffer_size 16k;', 'refused' ],
	[ 'scgi_busy_buffers_size below one buffer',
		'scgi_buffers 4 4k; scgi_busy_buffers_size 2k;', 'refused' ],
	[ 'scgi_busy_buffers_size of all buffers',
		'scgi_buffers 4 4k; scgi_busy_buffers_size 16k;', 'refused' ],
	[ 'scgi_busy_buffers_size of all buffers but one',
		'scgi_buffers 4 4k; scgi_busy_buffers_size 12k;', 'accepted' ],
	[ 'scgi_temp_file_write_size below one buffer',
		'scgi_buffers 4 4k; scgi_temp_file_write_size 2k;', 'refused' ],
	[ 'scgi_temp_file_write_size of one buffer',
		'scgi_buffers 4 4k; scgi_temp_file_write_size 4k;', 'accepted' ],
	[ 'scgi_max_temp_file_size below one buffer',
		'scgi_buffers 4 4k; scgi_max_temp_file_size 2k;', 'refused' ],
	[ 'scgi_max_temp_file_size of one buffer',
		'scgi_buffers 4 4k; scgi_max_temp_file_size 4k;', 'accepted' ],
	[ 'scgi_limit_rate not a size', 'scgi_limit_rate x;', 'refused' ],
);

my $tests = 0;
for my $r (@rows) {
	$tests += 2;
	$tests++ if defined $r->[4];
	$tests++ if defined $r->[5];
}
$t->plan($tests + @conf + 1 + 5);

my @fine = map { $_->[1] } grep { $_->[2] eq 'accepted' } @conf;
my $together = @fine ? start($t, port(8082), conf(@fine)) : '';

for my $c (@conf) {
	my ($name, $set, $expect) = @$c;
	my $got = $expect eq 'accepted' && $together eq 'accepted'
		? 'accepted' : start($t, port(8082), conf($set));
	is($got, $expect, $name);
}

my %sized = (
	small => 'scgi_busy_buffers_size 128k;',
	large => 'scgi_busy_buffers_size 128k; scgi_temp_file_write_size 128k;',
	busy => 'scgi_busy_buffers_size 32k; scgi_max_temp_file_size 0;',
);

my ($locations, $sized) = ('', '');
for my $name (sort keys %sized) {
	$sized .= "        location /$name/ {\n"
		. "            scgi_pass 127.0.0.1:%%PORT_8081%%;\n"
		. "            scgi_param QUERY_STRING \$query_string;\n"
		. "            scgi_buffers 64 4k;\n"
		. "            $sized{$name}\n"
		. "        }\n";
}
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ {\n"
		. "            scgi_pass 127.0.0.1:%%PORT_8081%%;\n"
		. "            scgi_param QUERY_STRING \$query_string;\n"
		. ($rows[$n][1] ? "            $rows[$n][1]\n" : '')
		. "        }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    error_log %%TESTDIR%%/scgi.log warn;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }

    server {
        listen       127.0.0.1:8083 sndbuf=256k;
        server_name  localhost;

$sized    }
}

END

$t->run_daemon(\&scgi_daemon, $t, $numbers);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my @held = grep { defined $rows[$_][4] } 0 .. $#rows;
my @blocking = grep { $rows[$_][1] =~ /buffering off|max_temp_file_size 0;/ } @held;
my %blocking = map { $_ => 1 } @blocking;
my %socket;
for my $n ((grep { !$blocking{$_} } @held), @blocking) {
	select undef, undef, undef, 0.2 if $blocking{$n};
	$socket{$n} = http_get("/$n/?$rows[$n][2]", start => 1);
}
select undef, undef, undef, 2;

my (%answer, %took);
$answer{$_} = http_end($socket{$_}) for sort { $a <=> $b } @held;
for my $n (grep { !defined $rows[$_][4] } 0 .. $#rows) {
	my $start = time();
	$answer{$n} = http_get("/$n/?$rows[$n][2]");
	$took{$n} = time() - $start;
}

for my $n (0 .. $#rows) {
	my ($name, $set, $query, $status, $held, $slow) = @{$rows[$n]};
	my $what = "$name: " . ($set || 'defaults') . ", $query";
	my $r = $answer{$n};
	my $took = $took{$n};
	my ($size) = $query =~ /b=(\d+)/;

	like($r, qr!^HTTP/1\.1 $status !, "$what: status");

	if ($status == 200 && defined $size) {
		my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
		is(difference($body // '', substr($numbers, 0, $size) . 'END'), 'none',
			"$what: body");
	} else {
		my $sent = $r =~ /X-Big: h+/ ? 'header' : 'no header';
		is($sent, $status == 200 ? 'header' : 'no header', "$what: header");
	}

	is(log_warnings($n), $held, "$what: temporary file")
		if defined $held;
	is($took >= 1 ? 1 : 0, $slow, "$what: a second or more")
		if defined $slow;
}

my @levels = glob($t->testdir() . '/scgi_temp_744/?/??');
is(scalar @levels, 1, 'scgi_temp_path: the level directories');

my ($small, $body) = writes($t, 'small');
is(difference($body, $numbers . 'END'), 'none',
	'scgi_temp_file_write_size: not set, body');
(my $large, $body) = writes($t, 'large');
is(difference($body, $numbers . 'END'), 'none',
	'scgi_temp_file_write_size: 128k, body');
cmp_ok($large, '<', $small / 2,
	'scgi_temp_file_write_size: 128k, fewer writes');

(my $busy, $body) = chunks(http("GET /busy/?b=$big HTTP/1.1\x0d\x0a"
	. "Host: localhost\x0d\x0aConnection: close\x0d\x0a\x0d\x0a",
	socket => client()));
is(difference($body, $numbers . 'END'), 'none',
	'scgi_busy_buffers_size: 32k, body');
cmp_ok($busy, '>=', 100, 'scgi_busy_buffers_size: 32k, chunks above 16k');

undef $t;

sub client {
	return IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8083),
	) || die "Can't connect to nginx: $!\n";
}

sub writes {
	my ($t, $name) = @_;
	my $before = write_calls($t);
	my $s = http_get("/$name/?b=$big&s=$name", start => 1,
		socket => client());
	$t->waitforfile($t->testdir() . "/sent_$name");
	my $calls = write_calls($t) - $before;
	my $r = http_end($s) // '';
	return ($calls, $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s ? $1 : '');
}

sub write_calls {
	my ($t) = @_;
	my $master = $t->read_file('nginx.pid') + 0;
	open my $f, '<', "/proc/$master/task/$master/children"
		or die "children: $!\n";
	my $calls = 0;
	for my $pid (split ' ', <$f> // '') {
		open my $io, '<', "/proc/$pid/io" or die "io: $!\n";
		$calls += join('', <$io>) =~ /^syscw: (\d+)/m ? $1 : 0;
	}
	return $calls;
}

sub chunks {
	my ($r) = @_;
	my $at = index($r, "\x0d\x0a\x0d\x0a") + 4;
	my ($body, $count) = ('', 0);
	while (substr($r, $at, 20) =~ /^([0-9a-f]+)\x0d\x0a/) {
		my $size = hex $1 or last;
		$body .= substr($r, $at + length($1) + 2, $size);
		$at += length($1) + 4 + $size;
		$count++ if $size > 16384 && $size <= 32768;
	}
	return ($count, $body);
}

sub difference {
	my ($got, $expected) = @_;
	return 'none' if $got eq $expected;
	return 'length ' . length($got) . ', not ' . length($expected)
		if length($got) != length($expected);
	($got ^ $expected) =~ /[^\0]/;
	return "at byte $-[0]";
}

sub log_warnings {
	my ($n) = @_;
	my $log = $t->read_file('scgi.log');
	my $count = () = $log =~ m!an upstream response is buffered to a temporary file[^\n]*request: "GET /$n/\?!g;
	return $count;
}

sub conf {
	my $locations = '';
	for my $n (0 .. $#_) {
		$locations .= "        location /$n/ {\n"
			. "            scgi_pass 127.0.0.1:%%PORT_8081%%;\n"
			. "            $_[$n]\n"
			. "        }\n";
	}
	return <<"END";
events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}
END
}

sub start {
	my ($t, $port, $conf) = @_;
	my $d = $t->testdir();

	$conf =~ s/127\.0\.0\.1:8080/127.0.0.1:$port/g;
	$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\n$conf\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', '/dev/null';
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		return 'refused' if waitpid($pid, WNOHANG) != 0;
		last if -s "$d/nginx.pid";
		select undef, undef, undef, 0.01;
	}

	my $started = -s "$d/nginx.pid";

	for (1 .. 500) {
		kill 'TERM', $pid;
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";
	return $started ? 'accepted' : 'no pid file';
}

sub scgi_daemon {
	my ($t, $numbers) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $len = '';
		while ($client->read(my $c, 1)) {
			last if $c eq ':';
			$len .= $c;
		}
		next unless $len =~ /^\d+$/;

		my $headers = '';
		$client->read($headers, $len + 1);
		my %h = split /\0/, substr($headers, 0, $len);

		my %q = map { split /=/, $_, 2 } split /&/, $h{QUERY_STRING} // '';

		my $answer = "Status: 200 OK\r\n"
			. "Content-Type: text/plain\r\n";
		$answer .= 'X-Big: ' . ('h' x $q{h}) . "\r\n" if $q{h};
		$answer .= "\r\n";
		$answer .= substr($numbers, 0, $q{b}) . 'END' if $q{b};

		print $client $answer;
		close $client;
		$t->write_file("sent_$q{s}", '') if $q{s};
	}
}
