#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Digest::MD5 qw/ md5_hex /;
use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $big = join '', map { sprintf "%07d\n", $_ } 1 .. 131072;

my $t = Test::Nginx->new()
	->has(qw/http memcached rewrite upstream_keepalive/)->plan(18)
	->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream memd {
        server 127.0.0.1:8081;
        keepalive 1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            set $memcached_key $uri;
            memcached_pass memd;
        }
    }
}

END

$t->run_daemon(\&memcached_fake_daemon, port(8081));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

my $s = http_get('/halves', start => 1);
my ($first, $eof) = read_until($s, qr/first-half/, 5);
like($first, qr/^HTTP\/1\.1 200 .*Content-Length: 21\x0d\x0a/s, 'halves, head');
like($first, qr/\x0d\x0a\x0d\x0afirst-half$/, 'first half before the second');
my ($second) = read_until($s, qr/second-half/, 5);
is($second, 'second-half', 'second half');
close $s;

like(http(<<EOF), qr/^HTTP\/1\.1 206 .*\x0d\x0a\x0d\x0alfsec$/s, 'halves, range');
GET /halves HTTP/1.1
Host: localhost
Connection: close
Range: bytes=8-12

EOF

my $r = http_get('/big') || '';
my $body = http_content($r) || '';
like($r, qr/^Content-Length: 1048576\x0d$/m, 'big value, header');
is(length($body), 1048576, 'big value, length');
is(md5_hex($body), md5_hex($big), 'big value, md5');

my $number = http_content(http_get('/number'));
like($number, qr/^\d+$/, 'connection number');
is(http_content(http_get('/big')), $big, 'big value again');
is(http_content(http_get('/number')), $number, 'same connection after a value');

$s = http_get('/cut', start => 1);
($r, $eof) = read_until($s, undef, 5);
like($r, qr/^Content-Length: 21\x0d\x0a.*\x0d\x0a\x0d\x0afirst-half$/ms,
	'cut value, what came');
ok($eof, 'cut value, connection closed');

is(logged($t, 'upstream prematurely closed connection while reading upstream'),
	1, 'cut value, error log');
is(logged($t, 'memcached sent invalid trailer'), 0, 'no invalid trailer');

my $head = 'reading response header from upstream';

http_get('/wrong');
is(trailer_phase($t, 'wrong'), $head, 'wrong trailer with the header');

http_get('/wrongcut');
is(trailer_phase($t, 'wrongcut'), $head, 'part of a wrong trailer with the header');

$s = http_get('/wronglate', start => 1);
($r) = read_until($s, qr/first-half/, 5);
http_get('/release');
($second) = read_until($s, qr/second-half/, 5);
is($second, 'second-half', 'wrong trailer after the header, value');
is(trailer_phase($t, 'wronglate'), 'reading upstream',
	'wrong trailer after the header');

sub read_until {
	my ($s, $re, $timeout) = @_;
	my ($got, $select, $end) = ('', IO::Select->new($s), time() + $timeout);

	while (!defined $re || $got !~ $re) {
		my $left = $end - time();
		return ($got, 0) if $left <= 0 || !$select->can_read($left);
		return ($got, 1) unless sysread($s, $got, 65536, length $got);
	}

	return ($got, 0);
}

sub logged {
	my ($t, $line) = @_;
	return scalar grep { /\[error\]/ && /\Q$line\E/ }
		split /\n/, $t->read_file('error.log');
}

sub trailer_phase {
	my ($t, $name) = @_;
	my $end = time() + 5;

	while (time() < $end) {
		return $1 if $t->read_file('error.log') =~
			/\[error\].* memcached sent invalid trailer while ([^,]+), .*"GET \/$name /;
		select undef, undef, undef, 0.02;
	}

	return 'no line';
}

sub memcached_fake_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $select = IO::Select->new($server);
	my ($accepted, $held, %number) = (0);

	while (my @ready = $select->can_read()) {
		for my $c (@ready) {
			if ($c == $server) {
				my $client = $server->accept() or next;
				$client->autoflush(1);
				$number{$client} = ++$accepted;
				$select->add($client);
				next;
			}

			my $l = <$c>;
			next if defined $l && answer($c, $l, $number{$c}, \$held);
			$select->remove($c);
			close $c;
		}
	}
}

sub answer {
	my ($c, $l, $number, $held) = @_;
	my $end = CRLF . 'END' . CRLF;

	return 0 unless $l =~ /^get (\/(\w+))\x0d\x0a/;
	my ($key, $name) = ($1, $2);

	if ($name eq 'halves' || $name eq 'cut') {
		print $c "VALUE $key 0 21" . CRLF . 'first-half';
		select undef, undef, undef, 1;
		return 0 if $name eq 'cut';
		print $c 'second-half' . $end;
		return 1;
	}

	if ($name eq 'wronglate') {
		print $c "VALUE $key 0 21" . CRLF . 'first-half';
		$$held = $c;
		return 1;
	}

	if ($name =~ /^wrong/) {
		print $c "VALUE $key 0 5" . CRLF . 'value' . CRLF
			. ($name eq 'wrongcut' ? 'EX' : 'EXD' . CRLF);
		return 1;
	}

	if ($name eq 'release') {
		print { $$held } 'second-half' . CRLF . 'EXD' . CRLF;
		undef $$held;
	}

	my $value = $name eq 'big' ? $big : $number;
	print $c "VALUE $key 0 " . length($value) . CRLF . $value . $end;
	return 1;
}
