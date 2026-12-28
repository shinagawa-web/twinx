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

my $t = Test::Nginx->new()->has(qw/http uwsgi cache/)->plan(19)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    uwsgi_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    uwsgi_cache        NAME;
    uwsgi_cache_key    $uri;
    uwsgi_cache_valid  200 1m;

    uwsgi_param  DOCUMENT_URI  $uri;
    uwsgi_param  QUERY_STRING  $query_string;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location / {
            uwsgi_pass 127.0.0.1:8081;
        }

        location /error {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_use_stale error;
        }

        location /http_500 {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_use_stale http_500;
        }

        location /updating {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_use_stale updating;
        }

        location /background {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_use_stale updating;
            uwsgi_cache_background_update on;
        }

        location /lock {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_lock on;
        }

        location /lock_timeout {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_lock on;
            uwsgi_cache_lock_timeout 300ms;
        }

        location /lock_age {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_lock on;
            uwsgi_cache_lock_age 300ms;
            uwsgi_cache_lock_timeout 3s;
        }

        location /range_offset {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_max_range_offset 2;
        }

        location /revalidate {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_cache_revalidate on;
        }
    }
}

EOF

$t->run_daemon(\&uwsgi_daemon, port(8081), $t->testdir());
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

my $d = $t->testdir();
my $old = 'h=X-Accel-Expires:+@1';
my $lm = 'h=Last-Modified:+Thu,+01+Jan+2026+00:00:00+GMT';

state("$_?$old") for qw!/plain /error /error_500 /http_500 /plain_500 /updating
	/background!;
state("$_?$old&$lm") for qw!/plain_reval /revalidate!;

is(state('/plain?c=none'), '502 EXPIRED', 'no use_stale, error');
is(state('/error?c=none'), 'STALE 1', 'use_stale error');
is(state('/error_500?s=500+X'), '500 EXPIRED 2',
	'use_stale error, not http_500');
is(state('/plain_500?s=500+X'), '500 EXPIRED 2', 'no use_stale, 500');
is(state('/http_500?s=500+X'), 'STALE 1', 'use_stale http_500');

is(during($d, 'updating', '/updating', '/updating'),
	'UPDATING 1, EXPIRED 2', 'use_stale updating');

is(state('/background'), 'STALE 1', 'background update');
is(state('/background'), 'HIT 2', 'background update, updated');

is(during($d, 'plain', '/plain_lock', '/plain_lock'), 'MISS 2, MISS 1',
	'no lock');
is(locked($d, 'lock', '/lock'), 'HIT 1, MISS 1', 'lock');

is(during($d, 'timeout', '/lock_timeout', '/lock_timeout', '/lock_timeout'),
	'MISS 2, MISS 3, MISS 1', 'lock timeout');
is(state('/lock_timeout'), 'HIT 1', 'lock timeout, cached once');

is(during($d, 'age', '/lock_age', '/lock_age', '/lock_age'),
	'MISS 2, HIT 2, MISS 1', 'lock age');

is(state('/range?b=0123456789', 'Range: bytes=5-'), 'MISS 0123456789',
	'range, no max offset');
is(state('/range'), 'HIT 0123456789', 'range, no max offset, cached');
is(state('/range_offset?b=0123456789', 'Range: bytes=5-'), 'MISS 0123456789',
	'max range offset');
is(state('/range_offset?b=0123456789'), 'MISS 0123456789',
	'max range offset, not cached');

is(state("/plain_reval?$lm"), 'EXPIRED 2', 'no revalidate');
is(state("/revalidate?$lm"), 'REVALIDATED 1', 'revalidate');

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

sub uwsgi_daemon {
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
		my $h = readn($client, 4);
		next unless defined $h;
		my (undef, $size) = unpack('Cv', $h);
		my $vars = readn($client, $size);
		next unless defined $vars;

		my %p;
		while (length $vars >= 4) {
			my $kl = unpack('v', substr($vars, 0, 2, ''));
			my $k = substr($vars, 0, $kl, '');
			my $vl = unpack('v', substr($vars, 0, 2, ''));
			$p{$k} = substr($vars, 0, $vl, '');
		}

		my $n = ++$count{$p{DOCUMENT_URI} // ''};

		my $pid = fork();

		if (defined $pid && $pid == 0) {
			answer($client, $d, $n, $p{HTTP_IF_MODIFIED_SINCE} // '',
				map { tr/+/ /; s/%(..)/chr(hex($1))/ger }
				split /&/, $p{QUERY_STRING} // '');
			POSIX::_exit(0);
		}

		close $client;
	}
}

sub answer {
	my ($client, $d, $n, $ims, @args) = @_;

	my ($status, $body, $end, $name, $fields) = ('200 OK', $n, '', '', '');

	for (@args) {
		$status = $1 if /^s=(.*)/;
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

	if ($ims ne '') {
		print $client "HTTP/1.1 304 Not Modified\r\n$fields\r\n";
		close $client;
		return;
	}

	print $client "HTTP/1.1 $status\r\nContent-Type: text/plain\r\n"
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
