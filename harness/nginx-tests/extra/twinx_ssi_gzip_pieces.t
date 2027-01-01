#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require Compress::Raw::Zlib; };
plan(skip_all => 'Compress::Raw::Zlib not found') if $@;

my $t = Test::Nginx->new()->has(qw/http proxy ssi gzip/);

$t->write_file_expand('nginx.conf', <<'CONF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        ssi on;
        gzip on;
        proxy_http_version 1.1;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /unbuffered/ {
            proxy_buffering off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /file/ {
            alias %%TESTDIR%%/;
        }
    }
}

CONF

my $command = '<!--#echo var="uri" -->';
my $noise = noise(200000);

$t->write_file('t.html', "$command$noise$command");
$t->run_daemon(\&http_daemon, port(8081), $t->testdir(), $command, $noise);
$t->plan(14)->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $uri ('/unbuffered/start', '/buffered/long') {
	my ($head, $during, $body, $ended) = get($t, $uri);
	my $start = $uri =~ /long/ ? $noise : 'first';

	like($head, qr/^Content-Encoding: gzip\x0d?$/mi, "$uri gzip");
	unlike($head, qr/^Content-Length/mi, "$uri no length");
	like($during, qr/^\Q$uri\E./s, "$uri start before the rest");
	ok($body eq "$uri$start${uri}last", "$uri body");
	ok($ended, "$uri end of the gzip stream");
}

my (undef, $during, $body, $ended) = get($t, '/unbuffered/early');

is($body, '/unbuffered/earlyfirst/unbuffered/earlylast', 'closed early, body');
ok(!$ended, 'closed early, no end of the gzip stream');

(undef, undef, $body, $ended) = get($t, '/file/t.html');

ok($body eq "/file/t.html$noise/file/t.html", 'file body');
ok($ended, 'file, end of the gzip stream');

sub noise {
	my ($length) = @_;
	my ($seed, $out) = (1, '');

	while (length $out < $length) {
		$seed = ($seed * 1103515245 + 12345) % 2147483648;
		$out .= chr(97 + ($seed >> 16) % 26);
	}

	return $out;
}

sub get {
	my ($t, $uri) = @_;

	my $s = http("GET $uri HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Accept-Encoding: gzip" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', '');
	while ($sel->can_read(3)) {
		$s->sysread($buf, 65536, length $buf) or last;
		($during) = inflated($buf);
		last if length $during > length $uri;
	}

	$t->write_file('seen' . ($uri =~ s!/!_!gr), '');

	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
	}

	return ((split /\x0d\x0a\x0d\x0a/, $buf, 2)[0], $during, inflated($buf));
}

sub inflated {
	my ($buf) = @_;

	my (undef, $data) = split /\x0d\x0a\x0d\x0a/, $buf, 2;
	my $coded = '';

	while (defined $data && $data =~ /\G([0-9a-f]+)\x0d\x0a/gc) {
		my ($n, $at) = (hex $1, pos $data);
		last unless $n;
		$coded .= substr($data, $at, $n);
		last if $at + $n + 2 > length $data;
		pos($data) = $at + $n + 2;
	}

	my ($z) = Compress::Raw::Zlib::Inflate->new(
		-WindowBits => Compress::Raw::Zlib::WANT_GZIP());
	my $body = '';
	my $status = $z->inflate($coded, $body);

	return ($body, $status == Compress::Raw::Zlib::Z_STREAM_END());
}

sub http_daemon {
	my ($port, $dir, $command, $noise) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		next unless $uri;

		my $first = $command . ($uri =~ /long/ ? $noise : 'first');
		my $last = "${command}last";
		my $length = length($first . $last) + ($uri =~ /early/ ? 10 : 0);

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "Content-Length: $length" . CRLF
			. "Connection: close" . CRLF . CRLF
			. $first;

		my $seen = "$dir/seen" . ($uri =~ s!/!_!gr);
		for (1 .. 100) {
			last if -e $seen;
			select undef, undef, undef, 0.1;
		}

		print $client $last;
		close $client;
	}
}
