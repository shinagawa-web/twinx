#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX ();
use Time::HiRes qw/ time sleep /;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(9);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_key $uri;
            proxy_cache_valid 200 1h;
            proxy_cache_lock on;
            proxy_cache_lock_age 2s;
            proxy_cache_lock_timeout 20s;
            add_header X-C $upstream_cache_status always;
        }
    }
}

END

$t->run_daemon(\&http_daemon, port(8081), $t->testdir());
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

my $first = ask('/first', 1);
ok(asked($t, 'first', 1), 'first asks upstream');
my $second = ask('/first', 2);
ok(asked($t, 'first', 2), 'second takes over');

release($t, 'first', 1, 'no-store');
like(http_end($first), qr/X-C: MISS/, 'first ends without storing');

my $third = ask('/first', 3);
sleep 0.3;
release($t, 'first', 2, 'max-age=60');
like(http_end($second), qr/X-C: MISS/, 'second ends and stores');
release($t, 'first', 3, 'max-age=60');
like(http_end($third), qr/X-C: HIT.*first 2$/s, 'third waits for the second');

$first = ask('/second', 1);
asked($t, 'second', 1);
$second = ask('/second', 2);
ok(asked($t, 'second', 2), 'second takes over again');

release($t, 'second', 2, 'no-store');
http_end($second);

my $start = time();
$third = ask('/second', 3);
ok(asked($t, 'second', 3), 'third asks upstream');
cmp_ok(time() - $start, '<', 1, 'lock is free when the second ends');

release($t, 'second', 1, 'no-store');
release($t, 'second', 3, 'no-store');
http_end($first);
like(http_end($third), qr/X-C: MISS.*second 3$/s, 'third ends');

sub ask {
	my ($uri, $n) = @_;
	return http_get("$uri?$n", start => 1);
}

sub asked {
	my ($t, $name, $n) = @_;
	return wait_file($t->testdir() . "/asked_${name}_$n");
}

sub release {
	my ($t, $name, $n, $control) = @_;
	$t->write_file("tmp_${name}_$n", $control);
	my $d = $t->testdir();
	rename "$d/tmp_${name}_$n", "$d/go_${name}_$n";
}

sub wait_file {
	my ($file) = @_;
	for (1 .. 700) {
		return 1 if -e $file;
		sleep 0.01;
	}
	return 0;
}

sub http_daemon {
	my ($port, $d) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		if ($pid) {
			close $client;
			next;
		}

		answer($client, $d);
		close $client;
		POSIX::_exit(0);
	}
}

sub answer {
	my ($client, $d) = @_;
	my ($name, $n);

	while (<$client>) {
		($name, $n) = ($1, $2) if m!^GET /(\w+)\?(\d) !;
		last if /^\x0d?\x0a?$/;
	}

	return unless defined $name;

	open my $asked, '>', "$d/asked_${name}_$n" or return;
	close $asked;

	return unless wait_file("$d/go_${name}_$n");
	open my $go, '<', "$d/go_${name}_$n" or return;
	my $control = <$go>;
	my $body = "$name $n";

	$client->syswrite("HTTP/1.1 200 OK\r\n"
		. "Connection: close\r\n"
		. "Cache-Control: $control\r\n"
		. 'Content-Length: ' . length($body) . "\r\n\r\n"
		. $body);
}
