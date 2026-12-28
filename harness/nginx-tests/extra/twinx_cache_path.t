#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use Digest::MD5 qw/ md5_hex /;
use POSIX qw/ WNOHANG /;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(45);

$t->run_daemon(\&http_daemon, port(8081));
$t->waitforsocket('127.0.0.1:' . port(8081));

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/flat  keys_zone=flat:1m;
    proxy_cache_path   %%TESTDIR%%/l1  keys_zone=l1:1m levels=1;
    proxy_cache_path   %%TESTDIR%%/l2  keys_zone=l2:1m levels=2;
    proxy_cache_path   %%TESTDIR%%/l12  keys_zone=l12:1m levels=1:2;
    proxy_cache_path   %%TESTDIR%%/l212  keys_zone=l212:1m levels=2:1:2;
    proxy_cache_path   %%TESTDIR%%/temp  keys_zone=temp:1m levels=1:2
                       use_temp_path=off;
    proxy_cache_path   %%TESTDIR%%/off0  keys_zone=off0:1m use_temp_path=off;
    proxy_cache_path   %%TESTDIR%%/off1  keys_zone=off1:1m levels=1:2
                       use_temp_path=off;
    proxy_cache_path   %%TESTDIR%%/off2  keys_zone=off2:1m levels=1:2
                       use_temp_path=off;
    proxy_cache_path   %%TESTDIR%%/on  keys_zone=on:1m levels=1:2;

    proxy_cache_key    $uri;
    proxy_cache_valid  200 1m;

    log_format status  '$uri $status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache $arg_z;
        }
        location /gone/ {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache $arg_z;
            proxy_temp_path %%TESTDIR%%/gone 1 2;
            access_log %%TESTDIR%%/gone.log status;
        }
        location /off {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache $arg_z;
            access_log %%TESTDIR%%/off.log status;
        }
        location /flat {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache flat;
        }
    }
}

END

my $d = $t->testdir();

$t->run();

my $m = md5_hex('/a');

state("/a?z=$_") for qw/flat l1 l2 l12 l212 temp/;

ok(-f "$d/flat/$m", 'no levels');
ok(-f "$d/l1/" . substr($m, -1) . "/$m", 'levels=1');
ok(-f "$d/l2/" . substr($m, -2) . "/$m", 'levels=2');
ok(-f "$d/l12/" . substr($m, -1) . '/' . substr($m, -3, 2) . "/$m", 'levels=1:2');
ok(-f "$d/l212/" . substr($m, -2) . '/' . substr($m, -3, 1) . '/' . substr($m, -5, 2)
	. "/$m", 'levels=2:1:2');
ok(-f "$d/temp/" . substr($m, -1) . '/' . substr($m, -3, 2) . "/$m",
	'levels=1:2, use_temp_path=off');

rmdir "$d/gone" or die "rmdir: $!";
is(state('/gone/a?z=temp'), 'MISS 1', 'use_temp_path=off, temp path gone');
is(state('/gone/a?z=temp'), 'HIT 1', 'use_temp_path=off, temp path gone, cached');
is(get('/gone/b?z=on'), '', 'use_temp_path=on, temp path gone, no answer');
unlike(get('/gone/b?z=on'), qr/X-C: HIT/, 'use_temp_path=on, temp path gone, not cached');
like(logged($t, 'gone.log'), qr{^/gone/b 200$}m, 'use_temp_path=on, temp path gone, upstream status logged');

rmdir "$d/$_" or die "rmdir: $!" for qw/off0 off1 off2/;
$t->write_file('off2', '');

my ($m0, $m1, $m2) = map { md5_hex("/off/$_") } 0 .. 2;

is(get("/off/$_?z=off$_"), '', "use_temp_path=off, $_, no answer") for 0 .. 2;
ok(!-e "$d/off0" && !-e "$d/off1", 'use_temp_path=off, cache path not made again');
like(logged($t, 'off.log'), qr{^/off/0 200$}m, 'use_temp_path=off, upstream status logged');

my $l1 = substr($m1, -1);

like($t->read_file('error.log'), qr{\[crit\] .*open\(\) "\Q$d\E/off0/$m0\.\d{10}" failed \(2: },
	'use_temp_path=off, cache path gone, logged');
like($t->read_file('error.log'), qr{\[crit\] .*mkdir\(\) "\Q$d\E/off1/$l1" failed \(2: },
	'use_temp_path=off, cache path gone, levels, logged');
like($t->read_file('error.log'), qr{\[crit\] .*open\(\) "\Q$d\E/off2/[^"]*/$m2\.\d{10}" failed \(20: },
	'use_temp_path=off, cache path is a file, logged');

my $held = http("GET /flat/held?d=1 HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a", start => 1);
select undef, undef, undef, 0.3;
mkdir file('/flat/held') or die "mkdir: $!";
is(brief(http_end($held)), 'MISS 1', 'file cannot be put in place, answer');
like(crit($t, 'rename'), qr{rename\(\) "[^"]+" to "\Q$d\E/flat/@{[md5_hex('/flat/held')]}" failed \(\d+: },
	'file cannot be put in place, logged');

is(state('/flat/a'), 'MISS 1', 'file');
is(state('/flat/a'), 'HIT 1', 'file cached');
unlink file('/flat/a');
is(state('/flat/a'), 'MISS 2', 'file removed');
ok(-f file('/flat/a'), 'file removed, written again');

state("/flat/$_") for qw/garbage empty cut one other/;

$t->write_file('flat/' . md5_hex('/flat/garbage'), 'garbage' x 100);
is(state('/flat/garbage'), 'MISS 2', 'file overwritten');
is(state('/flat/garbage'), 'HIT 2', 'file overwritten, cached again');
$t->write_file('flat/' . md5_hex('/flat/empty'), '');
is(state('/flat/empty'), 'MISS 2', 'file empty');
$t->write_file('flat/' . md5_hex('/flat/cut'), 'x' x 10);
is(state('/flat/cut'), 'MISS 2', 'file of 10 bytes');
$t->write_file('flat/' . md5_hex('/flat/one'), -f file('/flat/other')
	? $t->read_file('flat/' . md5_hex('/flat/other')) : '');
is(state('/flat/one'), 'MISS 2', 'file of another key');

$t->stop();

my @paths = (
	'levels=3' => '%%TESTDIR%%/c levels=3 keys_zone=A:1m',
		'invalid "levels" "levels=3"',
	'levels=0' => '%%TESTDIR%%/c levels=0 keys_zone=A:1m',
		'invalid "levels" "levels=0"',
	'levels=a' => '%%TESTDIR%%/c levels=a keys_zone=A:1m',
		'invalid "levels" "levels=a"',
	'levels of four' => '%%TESTDIR%%/c levels=1:1:1:1 keys_zone=A:1m',
		'invalid "levels" "levels=1:1:1:1"',
	'levels with nothing after a colon' => '%%TESTDIR%%/c levels=1: keys_zone=A:1m',
		'invalid "levels" "levels=1:"',
	'zone too small' => '%%TESTDIR%%/c keys_zone=A:1k',
		'keys zone "keys_zone=A:1k" is too small',
	'size of a zone' => '%%TESTDIR%%/c keys_zone=A:x',
		'invalid keys zone size "keys_zone=A:x"',
	'inactive' => '%%TESTDIR%%/c keys_zone=A:1m inactive=x',
		'invalid inactive value "inactive=x"',
	'max_size' => '%%TESTDIR%%/c keys_zone=A:1m max_size=x',
		'invalid max_size value "max_size=x"',
	'unknown parameter' => '%%TESTDIR%%/c keys_zone=A:1m nosuch=1',
		'invalid parameter "nosuch=1"',
	'path in a directory that is not there' => '%%TESTDIR%%/no/c keys_zone=A:1m',
		'mkdir() "%%TESTDIR%%/no/c" failed (2: No such file or directory)',
	'one zone twice' => '%%TESTDIR%%/c keys_zone=A:1m; '
		. 'proxy_cache_path %%TESTDIR%%/e keys_zone=A:1m',
		'duplicate zone "A"',
	'one path twice' => '%%TESTDIR%%/c keys_zone=A:1m; '
		. 'proxy_cache_path %%TESTDIR%%/c keys_zone=B:1m',
		'the same path name "%%TESTDIR%%/c" used in %%TESTDIR%%/nginx.conf and',
);

my $port = 8100;

while (my ($name, $conf, $said) = splice @paths, 0, 3) {
	is(start($t, $port++, "proxy_cache_path $conf;"), "exit 1\n$said", $name);
}

is(start($t, $port++, 'proxy_cache_path %%TESTDIR%%/c levels=1:2 keys_zone=A:1m '
	. 'inactive=1h max_size=1g min_free=1m;'), 'accepted', 'parameters');
is(start($t, $port++, 'proxy_cache_path %%TESTDIR%%/c keys_zone=A:1m; '
	. 'proxy_cache_use_stale error non_idempotent;'), 'accepted', 'use_stale non_idempotent');

undef $t;

sub get {
	my ($uri, $extra, $method) = @_;
	$method = 'GET' unless defined $method;
	$extra = defined $extra ? "$extra\n" : '';
	my $r = http(<<EOF);
$method $uri HTTP/1.1
Host: localhost
Connection: close
$extra
EOF
	return defined $r ? $r : '';
}

sub field {
	my ($r, $name) = @_;
	return join ', ', $r =~ /^$name: ([^\x0d]*)\x0d$/gmi;
}

sub brief {
	my ($r) = @_;
	$r =~ /^HTTP\/1\.1 (\d+)/ or return defined $r ? "no answer" : undef;
	my $status = $1;
	my $body = $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : '';
	$body = '' if $body =~ /^<html>/;
	return join ' ', grep { $_ ne '' } $status eq '200' ? '' : $status,
		field($r, 'X-C'), $body;
}

sub state {
	return brief(get(@_));
}

sub logged {
	my ($t, $name) = @_;
	my $d = $t->testdir();
	for (1 .. 50) {
		last if -s "$d/$name";
		select undef, undef, undef, 0.1;
	}
	return $t->read_file($name);
}

sub crit {
	my ($t, $call) = @_;
	for (1 .. 50) {
		my ($line) = $t->read_file('error.log') =~ /^(.*\[crit\] .*$call\(\).*)$/m;
		return $line if defined $line;
		select undef, undef, undef, 0.1;
	}
	return '';
}

sub file {
	return $t->testdir() . '/flat/' . md5_hex($_[0]);
}

sub start {
	my ($t, $port, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', "%%TEST_GLOBALS%%\ndaemon off;\nevents { }\n"
		. "http { %%TEST_GLOBALS_HTTP%% $conf server { listen 127.0.0.1:$port; } }\n");

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDERR, '>', "$d/start.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf', '-e', 'error.log')
			or POSIX::_exit(1);
	}

	my $up;
	for (1 .. 500) {
		return refusal($t) if waitpid($pid, WNOHANG) != 0;
		last if $up = -s "$d/nginx.pid";
		select undef, undef, undef, 0.01;
	}

	unless ($up) {
		kill 'KILL', $pid;
		waitpid($pid, 0);
		return 'no pid file';
	}

	for (1 .. 500) {
		kill 'TERM', $pid;
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";
	return 'accepted';
}

sub refusal {
	my ($t) = @_;
	my $status = $? & 127 ? 'signal ' . ($? & 127) : 'exit ' . ($? >> 8);
	my $d = $t->testdir();
	my $err = $t->read_file('start.err');
	my @lines = $err =~ /\[emerg\] (?:\d+#\d+: )?(.*?)(?: in \S+:\d+)?$/mg;

	s/\Q$d\E/%%TESTDIR%%/g, s/nginx\.conf:\d+/nginx.conf/g for @lines;
	return join "\n", $status, @lines ? @lines : "no [emerg]: $err";
}

sub http_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	my %count;

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my ($method, $uri, $args) = ('', '', '');

		while (<$client>) {
			($method, $uri, $args) = ($1, $2, $3)
				if /^(\S+) ([^ ?]*)\??(\S*) HTTP/;
			last if /^\x0d?\x0a?$/;
		}

		next if $uri eq '';

		my $n = ++$count{$uri};
		my $pid = fork();

		if (defined $pid && $pid == 0) {
			answer($client, $method, $n, map { tr/+/ /; s/%(..)/chr(hex($1))/ger }
				split /&/, $args);
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($client, $method, $n, @args) = @_;

	my ($status, $body, $end, $delay, $fields) = ('200 OK', $n, '', 0, '');

	for (@args) {
		$status = $1 if /^s=(.*)/;
		$body = $1 if /^b=(.*)/;
		$end = $1 if /^c=(.*)/;
		$delay = $1 if /^d=(.*)/;
		$fields .= "$1\x0d\x0a" if /^h=(.*)/;
	}

	select undef, undef, undef, $delay if $delay;
	return if $end eq 'none';

	my $version = $end eq 'old' ? '1.0' : '1.1';
	$fields .= $end eq 'chunked' ? "Transfer-Encoding: chunked\x0d\x0a"
		: $end eq '' ? 'Content-Length: ' . length($body) . "\x0d\x0a" : '';
	$body = sprintf("%x\x0d\x0a%s\x0d\x0a0\x0d\x0a\x0d\x0a", length($body), $body)
		if $end eq 'chunked';

	print $client "HTTP/$version $status\x0d\x0a" . $fields
		. "Connection: close\x0d\x0a\x0d\x0a" . ($method eq 'HEAD' ? '' : $body);
}
