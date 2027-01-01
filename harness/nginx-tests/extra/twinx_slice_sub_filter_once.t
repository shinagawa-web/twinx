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

my $twinx = $Test::Nginx::NGINX =~ m!(^|/)twinx$!;
my $t = Test::Nginx->new()->has(qw/http proxy slice sub/)->plan(3);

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
        sub_filter ab X;
        sub_filter_types *;
        proxy_set_header Range $slice_range;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
        location /off/ {
            sub_filter_once off;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

is(http_content(http_get('/each')), $twinx ? 'X..ab..' : 'X..X..',
	'once, a match in each slice');
is(http_content(http_get('/off/edge')), $twinx ? '...X...' : '...ab...',
	'once off, a match over the edge');
is(http_content(http_get('/edge')), $twinx ? '...X...' : '...ab...',
	'once, a match over the edge');

###############################################################################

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
		my $body = $request =~ /edge/ ? '...ab...' : 'ab..ab..';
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
