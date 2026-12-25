#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Time::HiRes;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    http3 off;
    http3_hq on;

    server {
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 200 "pid=$pid.";
        }

        location /slow {
            limit_rate 1000;
            alias %%TESTDIR%%/slow;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        keepalive_requests 2;

        location / {
            return 200 ok;
        }

        location /slow {
            limit_rate 1000;
            alias %%TESTDIR%%/slow;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  localhost;

        keepalive_time 1s;

        location / {
            return 200 ok;
        }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->write_file('slow', 'x' x 3000);

$t->plan(20)->run();

my $limit = 'reached maximum number of requests';

my $s = hq(8981);
my $got = get($s, 1, '/');
is($got->{body}{0}, 'ok', 'requests - first');
is($got->{close}, undef, 'requests - open after the first');
$got = get($s, 3, '/slow');
is(length($got->{body}{4} || ''), 3000, 'requests - last answered whole');
is($got->{close}{error}, 0x100, 'requests - close code');
is($got->{close}{phrase}, $limit, 'requests - close reason');

$s = hq(8981);
$got = get($s, 3, '/', '/', '/');
is($got->{body}{4}, 'ok', 'together - last answered');
is($got->{body}{8}, undef, 'together - next not answered');
is($got->{reset}{8}, 0x10b, 'together - next rejected');
is($got->{close}{error}, 0x100, 'together - close code');

$s = hq(8981);
$got = get($s, 3, ('/') x 5);
is($got->{close}{error}, 0x107, 'twice the limit - close code');

$s = hq(8982);
$got = get($s, 1.5, '/');
is($got->{body}{0}, 'ok', 'time - first');
is($got->{close}, undef, 'time - open without a request');
$got = get($s, 3, '/');
is($got->{body}{4}, 'ok', 'time - last answered');
is($got->{close}{error}, 0x100, 'time - close code');
is($got->{close}{phrase}, $limit, 'time - close reason');

my $idle = hq(8980);
my ($old) = (get($idle, 0.5, '/')->{body}{0} || '') =~ /pid=(\d+)\./;
my $busy = hq(8980);
get($busy, 0.5, '/slow');

my $master = $t->read_file('nginx.pid');
chomp $master;

$t->reload();

my $new = stop_new($master, $old);
my $gone;

my $done = eval {
	is(get($idle, 3)->{close}{phrase}, 'connection shutdown', 'reload - idle');
	$got = get($busy, 5);
	is($got->{close}{phrase}, 'connection shutdown', 'reload - busy');
	is(length($busy->{hq}{0} || ''), 3000, 'reload - answered whole');

	for (1 .. 300) {
		last if $gone = !kill 0, $old;
		select undef, undef, undef, 0.1;
	}
	1;
};
my $error = $@;

kill 'CONT', $new if $new;
die $error unless $done;

ok($gone, 'reload - old worker gone');
like(http_get('/'), qr/pid=(?!$old\.)\d+\./, 'reload - new worker answers');

sub stop_new {
	my ($master, $old) = @_;

	for (1 .. 500) {
		open my $f, '<', "/proc/$master/task/$master/children" or last;
		my ($pid) = grep { $_ != $old } split ' ', <$f> // '';
		if ($pid) {
			kill 'STOP', $pid;
			return $pid;
		}
		select undef, undef, undef, 0.01;
	}

	return;
}

sub hq {
	my ($port) = @_;
	no warnings 'redefine';
	my $write = \&Test::Nginx::HTTP3::raw_write;
	local *Test::Nginx::HTTP3::raw_write = sub {
		return defined $_[2] ? $write->(@_) : 1;
	};
	return Test::Nginx::HTTP3->new($port);
}

sub get {
	my ($s, $wait, @uris) = @_;
	$s->raw_write(join '', map { $s->build_stream("GET $_\x0d\x0a") } @uris)
		if @uris;

	my $got = { body => $s->{hq} ||= {} };
	my $end = Time::HiRes::time() + $wait;

	while ((my $left = $end - Time::HiRes::time()) > 0) {
		my ($sid, $data) = $s->read_stream_message($left);
		$s->{hq}{$sid} .= $data if defined $sid;
		for my $frame (splice @{$s->{frames_in}}) {
			$got->{reset}{$frame->{sid}} = $frame->{code}
				if $frame->{type} eq 'RESET_STREAM';
			$got->{close} = $frame
				if $frame->{type} eq 'CONNECTION_CLOSE';
		}
		last if $got->{close};
	}

	return $got;
}
