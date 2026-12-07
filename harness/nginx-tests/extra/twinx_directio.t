#!/usr/bin/perl

# twinx-stage: 10

use warnings;
use strict;

use Test::More;

use Fcntl qw/ O_RDONLY /;
use IO::Socket::INET;
use Socket qw/ CRLF SOL_SOCKET SO_RCVBUF sockaddr_in inet_aton /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'Linux only') unless $^O eq 'linux' && -d '/proc/self/fdinfo';

my $o_direct = eval { Fcntl::O_DIRECT() };
plan(skip_all => 'no O_DIRECT') unless $o_direct;

my $t = Test::Nginx->new()->has(qw/http/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /direct/ {
            alias %%TESTDIR%%/;
            directio 4k;
        }

        location /aligned/ {
            alias %%TESTDIR%%/;
            directio 4k;
            directio_alignment 4k;
        }

        location /sendfile/ {
            alias %%TESTDIR%%/;
            directio 4k;
            sendfile on;
        }

        location /plain/ {
            alias %%TESTDIR%%/;
        }

        location /off/ {
            alias %%TESTDIR%%/;
            directio off;
        }
    }
}

EOF

my $big = join('', map { sprintf "%07d\n", $_ } 1 .. 1048576) . 'tail';
$t->write_file('big.txt', $big);
$t->write_file('small.txt', 'x' x 3000);

my $d = $t->testdir();
if (!sysopen(my $fh, "$d/big.txt", O_RDONLY | $o_direct)) {
	plan(skip_all => "O_DIRECT refused in $d: $!");
} else {
	close $fh;
}

$t->plan(14)->run();

is(flags('/direct/big.txt'), 1, 'directio sets O_DIRECT');
is(flags('/aligned/big.txt'), 1, 'directio with directio_alignment');
is(flags('/sendfile/big.txt'), 1, 'directio with sendfile');
is(flags('/plain/big.txt'), 0, 'no O_DIRECT without directio');
is(flags('/off/big.txt'), 0, 'no O_DIRECT with directio off');

for my $l (qw/ direct aligned sendfile /) {
	is(body("/$l/big.txt"), $big, "$l body");
	is(body("/$l/big.txt", 'bytes=1000-200999'), substr($big, 1000, 200000),
		"$l range");
}

is(body('/direct/big.txt', 'bytes=-77'), substr($big, -77), 'last bytes');
is(body('/direct/small.txt'), 'x' x 3000, 'small file');

unlike($t->read_file('error.log'), qr/\[alert\]/, 'no alerts');

sub flags {
	my ($uri) = @_;

	for (1 .. 50) {
		last unless defined descriptor("$d/big.txt");
		sleep 0.1;
	}

	my $s = IO::Socket::INET->new(Proto => 'tcp') or die "socket: $!";
	setsockopt($s, SOL_SOCKET, SO_RCVBUF, 4096);
	connect($s, sockaddr_in(port(8080), inet_aton('127.0.0.1')))
		or die "connect: $!";
	print $s "GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n";

	my $buf;
	sysread($s, $buf, 1024);

	my $flags;
	for (1 .. 50) {
		$flags = descriptor("$d/big.txt");
		last if defined $flags;
		sleep 0.1;
	}

	close $s;
	return undef unless defined $flags;
	return $flags & $o_direct ? 1 : 0;
}

sub descriptor {
	my ($path) = @_;

	for my $fd (glob '/proc/[0-9]*/fd/*') {
		my $link = readlink $fd;
		next unless defined $link && $link eq $path;
		(my $info = $fd) =~ s!/fd/!/fdinfo/!;
		open my $fh, '<', $info or next;
		local $/;
		my $text = <$fh>;
		return oct($1) if $text =~ /^flags:\s*(\d+)/m;
	}

	return undef;
}

sub body {
	my ($uri, $range) = @_;

	my $r = http(
		"GET $uri HTTP/1.0" . CRLF
		. "Host: localhost" . CRLF
		. ($range ? "Range: $range" . CRLF : '')
		. CRLF
	);

	return undef unless defined $r && $r =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	return $1;
}
