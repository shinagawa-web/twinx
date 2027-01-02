#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy slice sub addition ssi gzip/)
	->plan(24);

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

        slice 4;
        proxy_set_header Range $slice_range;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }

        location /sub {
            sub_filter ab X;
            sub_filter_once off;
            sub_filter_types *;
            proxy_pass http://127.0.0.1:8081;
        }

        location /empty {
            sub_filter $arg_none X;
            sub_filter_types *;
            proxy_pass http://127.0.0.1:8081;
        }

        location /after {
            add_after_body /text;
            addition_types *;
            proxy_pass http://127.0.0.1:8081;
        }

        location /ssi {
            ssi on;
            ssi_types *;
            proxy_pass http://127.0.0.1:8081;
        }

        location /gzip {
            gzip on;
            gzip_min_length 0;
            gzip_types *;
            proxy_pass http://127.0.0.1:8081;
        }

        location = /text {
            slice 0;
            return 200 AFTER;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my $r = range('/sub');
like($r, qr/^HTTP\/1\.1 200 /, 'sub_filter, no range, status');
is(http_content($r), 'X..X..', 'sub_filter, no range, body');

whole('/sub', '0-3', 'X..');
whole('/sub', '0-7', 'X..X..');
whole('/sub', '2-5', 'X..X');
whole('/after', '0-3', 'ab..AFTER');
whole('/ssi', '0-3', 'ab..');

$r = range('/gzip', '0-3', 'Accept-Encoding: gzip');
like($r, qr/^HTTP\/1\.1 200 .*^Content-Encoding: gzip/ms, 'gzip, status');
unlike($r, qr/^Content-Range:/mi, 'gzip, no Content-Range');

partial('/', '0-3', 'ab..');
partial('/', '0-7', 'ab..ab..');
partial('/', '2-5', '..ab');
partial('/empty', '2-5', '..ab');
partial('/gzip', '2-5', '..ab');

###############################################################################

sub range {
	my ($uri, $range, @headers) = @_;
	push @headers, "Range: bytes=$range" if defined $range;
	return http(join CRLF, "GET $uri HTTP/1.1", 'Host: localhost',
		'Connection: close', @headers, '', '');
}

sub whole {
	my ($uri, $range, $body) = @_;
	my $r = range($uri, $range);
	like($r, qr/^HTTP\/1\.1 200 (?!.*^Content-Range:)/msi,
		"$uri $range, 200, no Content-Range");
	is(http_content($r), $body, "$uri $range, body");
}

sub partial {
	my ($uri, $range, $body) = @_;
	my $r = range($uri, $range);
	like($r, qr/^HTTP\/1\.1 206 .*^Content-Range: bytes $range\/8\x0d$/ms,
		"$uri $range, 206");
	is(http_content($r), $body, "$uri $range, body");
}

sub http_daemon {
	my ($port) = @_;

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
		my $request = '';
		while (<$client>) {
			$request .= $_;
			last if /^\x0d?\x0a?$/;
		}

		my ($from, $to) = $request =~ /^Range: bytes=(\d+)-(\d+)/mi
			or next;
		my $body = 'ab..ab..';
		$to = length($body) - 1 if $to >= length $body;

		print $client 'HTTP/1.1 206 Partial Content' . CRLF
			. 'Content-Type: text/plain' . CRLF
			. 'Content-Length: ' . ($to - $from + 1) . CRLF
			. "Content-Range: bytes $from-$to/" . length($body) . CRLF
			. 'Connection: close' . CRLF . CRLF
			. substr($body, $from, $to - $from + 1);
		close $client;
	}
}

###############################################################################
