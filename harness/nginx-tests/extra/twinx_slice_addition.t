#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy slice addition/);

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

        location / {
            slice 4k;
            add_after_body /after;
            addition_types text/plain;
            proxy_set_header Range $slice_range;
            proxy_pass http://127.0.0.1:8081;
        }

        location /after {
            return 200 "AFTER\n";
        }
    }
}

EOF

my $body = join '', map { sprintf "%07d\n", $_ } 1 .. 1500;
my $first = substr($body, 0, 4096);
my $want = "${body}AFTER\n";

my $gate = $t->testdir() . '/gate';

$t->run_daemon(\&http_daemon, port(8081), $body, $gate);
$t->plan(6)->run()->waitforsocket('127.0.0.1:' . port(8081));

my ($begun, $got) = get('1.0', qr/\x0d\x0a\x0d\x0a\Q$first\E/, $gate);
like($begun, qr/^HTTP\/1\.1 200 .*\x0d\x0a\x0d\x0a\Q$first\E$/s,
	'first slice before the second');
unlike($got, qr/^Content-Length:/mi, 'no length');
is(http_content($got), $want, 'body, text after it');

unlink $gate;

($begun, $got) = get('1.1', qr/\x0d\x0a\x0d\x0a.*\Q$first\E/s, $gate);
like($begun, qr/^HTTP\/1\.1 200 .*\Q$first\E(\x0d\x0a)?$/s,
	'chunked, first slice before the second');
like($got, qr/\x0d\x0a0\x0d\x0a\x0d\x0a$/, 'chunked, last chunk');
is(http_content($got), $want, 'chunked, body');

###############################################################################

sub get {
	my ($version, $re, $gate) = @_;

	my $s = http("GET / HTTP/$version" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF . CRLF, start => 1);

	my $begun = read_until($s, $re, 5);
	open my $fh, '>', $gate or die "Can't create $gate: $!\n";
	close $fh;

	return ($begun, $begun . read_until($s, undef, 5));
}

sub read_until {
	my ($s, $re, $timeout) = @_;
	my $data = '';
	my $select = IO::Select->new($s);
	while ($select->can_read($timeout)) {
		sysread($s, $data, 65536, length $data) or last;
		last if defined $re && $data =~ $re;
	}
	return $data;
}

sub http_daemon {
	my ($port, $body, $gate) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $pid = fork();
		next if $pid;

		my $request = '';
		while (<$client>) {
			$request .= $_;
			last if /^\x0d?\x0a?$/;
		}

		my ($from, $to) = $request =~ /^Range: bytes=(\d+)-(\d+)/mi
			or exit;
		$to = length($body) - 1 if $to >= length $body;

		if ($request =~ m!^GET /! && $from > 0) {
			for (1 .. 1000) {
				last if -e $gate;
				select undef, undef, undef, 0.01;
			}
		}

		print $client 'HTTP/1.1 206 Partial Content' . CRLF
			. 'Content-Type: text/plain' . CRLF
			. 'Content-Length: ' . ($to - $from + 1) . CRLF
			. "Content-Range: bytes $from-$to/" . length($body) . CRLF
			. 'Connection: close' . CRLF . CRLF
			. substr($body, $from, $to - $from + 1);
		close $client;
		exit;
	}
}

###############################################################################
