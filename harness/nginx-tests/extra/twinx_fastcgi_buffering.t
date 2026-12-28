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

eval { require FCGI; };
plan(skip_all => 'FCGI not installed') if $@;

my $t = Test::Nginx->new()->has(qw/http fastcgi/);

my $big = 10000000;
my $numbers = join '', map { sprintf "%09d\n", $_ } 1 .. $big / 10;

my @rows = (
	[ 'fastcgi_buffer_size', '', 'h=10000', 502 ],
	[ 'fastcgi_buffer_size', 'fastcgi_buffer_size 1k;', 'h=2000', 502 ],
	[ 'fastcgi_buffer_size', 'fastcgi_buffer_size 12k;', 'h=10000', 200 ],
	[ 'fastcgi_buffers', 'fastcgi_buffers 4 4k;', "b=$big", 200, 1 ],
	[ 'fastcgi_buffers', 'fastcgi_buffers 4096 4k;', "b=$big", 200, 0 ],
	[ 'fastcgi_max_temp_file_size',
		'fastcgi_buffers 4 4k; fastcgi_max_temp_file_size 0;',
		"b=$big", 200, 0 ],
	[ 'fastcgi_temp_file_write_size',
		'fastcgi_buffers 4 4k; fastcgi_temp_file_write_size 64k;',
		"b=$big", 200, 1 ],
	[ 'fastcgi_busy_buffers_size',
		'fastcgi_buffers 4 4k; fastcgi_busy_buffers_size 8k;',
		"b=$big", 200, 1 ],
	[ 'fastcgi_limit_rate', 'fastcgi_limit_rate 40k;', 'b=100000', 200,
		undef, 1 ],
	[ 'fastcgi_limit_rate', '', 'b=100000', 200, undef, 0 ],
);

my @conf = (
	[ 'fastcgi_buffers of one buffer', 'fastcgi_buffers 1 4k;', 'refused' ],
	[ 'fastcgi_buffers of two buffers', 'fastcgi_buffers 2 4k;'
		. ' fastcgi_busy_buffers_size 4k;', 'accepted' ],
	[ 'fastcgi_buffer_size whose default busy size is too large',
		'fastcgi_buffer_size 16k;', 'refused' ],
	[ 'fastcgi_busy_buffers_size below one buffer',
		'fastcgi_buffers 4 4k; fastcgi_busy_buffers_size 2k;', 'refused' ],
	[ 'fastcgi_busy_buffers_size of all buffers',
		'fastcgi_buffers 4 4k; fastcgi_busy_buffers_size 16k;', 'refused' ],
	[ 'fastcgi_busy_buffers_size of all buffers but one',
		'fastcgi_buffers 4 4k; fastcgi_busy_buffers_size 12k;', 'accepted' ],
	[ 'fastcgi_temp_file_write_size below one buffer',
		'fastcgi_buffers 4 4k; fastcgi_temp_file_write_size 2k;', 'refused' ],
	[ 'fastcgi_temp_file_write_size of one buffer',
		'fastcgi_buffers 4 4k; fastcgi_temp_file_write_size 4k;', 'accepted' ],
	[ 'fastcgi_max_temp_file_size below one buffer',
		'fastcgi_buffers 4 4k; fastcgi_max_temp_file_size 2k;', 'refused' ],
	[ 'fastcgi_max_temp_file_size of one buffer',
		'fastcgi_buffers 4 4k; fastcgi_max_temp_file_size 4k;', 'accepted' ],
	[ 'fastcgi_limit_rate not a size', 'fastcgi_limit_rate x;', 'refused' ],
);

my $tests = 0;
for my $r (@rows) {
	$tests += 2;
	$tests++ if defined $r->[4];
	$tests++ if defined $r->[5];
}
$t->plan($tests + @conf);

my @fine = map { $_->[1] } grep { $_->[2] eq 'accepted' } @conf;
my $together = @fine ? start($t, port(8082), conf(@fine)) : '';

for my $c (@conf) {
	my ($name, $set, $expect) = @$c;
	my $got = $expect eq 'accepted' && $together eq 'accepted'
		? 'accepted' : start($t, port(8082), conf($set));
	is($got, $expect, $name);
}

my $locations = '';
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ {\n"
		. "            fastcgi_pass 127.0.0.1:%%PORT_8081%%;\n"
		. "            fastcgi_param QUERY_STRING \$query_string;\n"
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

    error_log %%TESTDIR%%/fastcgi.log warn;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

END

$t->run_daemon(\&fastcgi_daemon, $numbers);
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

undef $t;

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
	my $log = $t->read_file('fastcgi.log');
	my $count = () = $log =~ m!an upstream response is buffered to a temporary file[^\n]*request: "GET /$n/\?!g;
	return $count;
}

sub conf {
	my $locations = '';
	for my $n (0 .. $#_) {
		$locations .= "        location /$n/ {\n"
			. "            fastcgi_pass 127.0.0.1:%%PORT_8081%%;\n"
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

sub fastcgi_daemon {
	my ($numbers) = @_;

	my $socket = FCGI::OpenSocket('127.0.0.1:' . port(8081), 5);
	my $request = FCGI::Request(\*STDIN, \*STDOUT, \*STDERR, \%ENV,
		$socket);

	while ($request->Accept() >= 0) {
		my %q = map { split /=/, $_, 2 } split /&/, $ENV{QUERY_STRING} // '';

		print "Content-Type: text/plain\r\n";
		print 'X-Big: ' . ('h' x $q{h}) . "\r\n" if $q{h};
		print "\r\n";
		print substr($numbers, 0, $q{b}), 'END' if $q{b};
	}

	FCGI::CloseSocket($socket);
}
