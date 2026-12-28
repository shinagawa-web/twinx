#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX ();

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_start http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http scgi cache/)->plan(8)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    scgi_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    scgi_cache        NAME;
    scgi_cache_key    $uri;
    scgi_cache_valid  200 1m;

    scgi_param  DOCUMENT_URI  $uri;
    scgi_param  QUERY_STRING  $query_string;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location / {
            scgi_pass 127.0.0.1:8081;
        }

        location /error {
            scgi_pass 127.0.0.1:8081;
            scgi_cache_use_stale error;
        }

        location /background {
            scgi_pass 127.0.0.1:8081;
            scgi_cache_use_stale updating;
            scgi_cache_background_update on;
        }

        location /lock {
            scgi_pass 127.0.0.1:8081;
            scgi_cache_lock on;
        }

        location /lock_timeout {
            scgi_pass 127.0.0.1:8081;
            scgi_cache_lock on;
            scgi_cache_lock_timeout 300ms;
        }

        location /lock_age {
            scgi_pass 127.0.0.1:8081;
            scgi_cache_lock on;
            scgi_cache_lock_age 300ms;
            scgi_cache_lock_timeout 3s;
        }

        location /range_offset {
            scgi_pass 127.0.0.1:8081;
            scgi_cache_max_range_offset 2;
        }
    }
}

EOF

$t->run_daemon(\&scgi_daemon, port(8081), $t->testdir());
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $d = $t->testdir();
my $old = 'h=X-Accel-Expires:+@1';

state("$_?$old") for qw!/error /background!;

is(state('/error?c=none'), 'STALE 1', 'use_stale');

is(state('/background'), 'STALE 1', 'background update');
is(state('/background'), 'HIT 2', 'background update, updated');

is(locked($d, 'lock', '/lock'), 'HIT 1, MISS 1', 'lock');
is(during($d, 'timeout', '/lock_timeout', '/lock_timeout', '/lock_timeout'),
	'MISS 2, MISS 3, MISS 1', 'lock timeout');
is(during($d, 'age', '/lock_age', '/lock_age', '/lock_age'),
	'MISS 2, HIT 2, MISS 1', 'lock age');

is(state('/range_offset?b=0123456789', 'Range: bytes=5-'), 'MISS 0123456789',
	'max range offset');
is(state('/range_offset?b=0123456789'), 'MISS 0123456789',
	'max range offset, not cached');

sub get {
	my ($uri, $extra) = @_;
	$extra = defined $extra ? "$extra\n" : '';
	my $r = http(<<EOF);
GET $uri HTTP/1.1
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
	$r =~ /^HTTP\/1\.1 (\d+)/ or return 'no answer';
	my $status = $1;
	my $body = $r =~ /\x0d\x0a\x0d\x0a(.*)$/s ? $1 : '';
	$body = '' if $body =~ /^<html>/;
	return join ' ', grep { $_ ne '' } $status eq '200' ? '' : $status,
		field($r, 'X-C'), $body;
}

sub state {
	return brief(get(@_));
}

sub begin {
	my ($uri) = @_;
	return http_start("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n");
}

sub end {
	my ($s) = @_;
	return brief(($s && http_end($s)) || '');
}

sub during {
	my ($d, $name, $uri, @others) = @_;
	my $s = begin("$uri?w=$name");
	wait_file("$d/$name.got");
	my @r = map { state($_) } @others;
	touch("$d/$name.go");
	return join ', ', @r, end($s);
}

sub locked {
	my ($d, $name, $uri) = @_;
	my $s = begin("$uri?w=$name");
	wait_file("$d/$name.got");
	my $other = begin($uri);
	IO::Select->new($other)->can_read(0.5);
	touch("$d/$name.go");
	return join ', ', end($other), end($s);
}

sub touch {
	my ($path) = @_;
	open my $f, '>', $path or die "Can't create $path: $!\n";
	close $f;
}

sub wait_file {
	my ($path) = @_;
	for (1 .. 500) {
		return if -e $path;
		select undef, undef, undef, 0.02;
	}
}

sub scgi_daemon {
	my ($port, $d) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	my %count;

	while (my $client = $server->accept()) {
		my $len = '';
		while (1) {
			my $c = readn($client, 1);
			last unless defined $c && $c ne ':';
			$len .= $c;
		}
		next unless $len =~ /^\d+$/;

		my $headers = readn($client, $len + 1);
		next unless defined $headers;
		my %p = split /\x00/, substr($headers, 0, $len);

		my $n = ++$count{$p{DOCUMENT_URI} // ''};

		my $pid = fork();

		if (defined $pid && $pid == 0) {
			answer($client, $d, $n,
				map { tr/+/ /; s/%(..)/chr(hex($1))/ger }
				split /&/, $p{QUERY_STRING} // '');
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($client, $d, $n, @args) = @_;

	my ($body, $end, $name, $fields) = ($n, '', '', '');

	for (@args) {
		$body = $1 if /^b=(.*)/;
		$end = $1 if /^c=(.*)/;
		$name = $1 if /^w=(.*)/;
		$fields .= "$1\r\n" if /^h=(.*)/;
	}

	if ($name ne '') {
		touch("$d/$name.got");
		wait_file("$d/$name.go");
	}
	return if $end eq 'none';

	print $client "Status: 200 OK\r\nContent-Type: text/plain\r\n"
		. 'Content-Length: ' . length($body) . "\r\n$fields\r\n" . $body;

	close $client;
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
