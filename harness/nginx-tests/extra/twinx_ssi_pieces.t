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

my $t = Test::Nginx->new()->has(qw/http proxy ssi rewrite/);

$t->write_file_expand('nginx.conf', <<'EOC');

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

        location / {
            proxy_buffering off;
            proxy_http_version 1.1;
            proxy_pass http://127.0.0.1:8081;
        }

        location /file/ {
            alias %%TESTDIR%%/;
        }

        location /kept/ {
            alias %%TESTDIR%%/;
            ssi_last_modified on;
        }

        location /included {
            return 200 "INCLUDED";
        }
    }
}

EOC

my $file = join '', map { sprintf "%07d\n", $_ } 1 .. 16384;
my $command = '<!--#include virtual="/included" -->';
$t->write_file('t.html', "$file$command tail\n");
$t->write_file('plain.html', $file);
utime(23436000, 23436000, $t->testdir() . '/t.html');
$t->write_file('errmsg.html', '<!--#echo -->|<!--#config errmsg="one" -->'
	. '<!--#echo -->|<!--#unknown -->|<!--#config errmsg="two" --><!--#echo -->');

$t->run_daemon(\&http_daemon, port(8081), $t->testdir(), $command);
$t->plan(19)->run()->waitforsocket('127.0.0.1:' . port(8081));

my ($head, $during, $body, $ended) = get($t, '/plain.html');

like($during, qr/first/, 'no command, first part before the rest');
is($body, "first<b>\nlast\n", 'no command, body');
like($head, qr/Transfer-Encoding: chunked/i, 'no command, chunked');
unlike($head, qr/Content-Length|ETag|Last-Modified/i, 'no command, headers');
ok($ended, 'no command, last chunk');

($head, $during, $body, $ended) = get($t, '/command.html');

like($during, qr/first/, 'command, first part before the rest');
is($body, "first<b>\nmore INCLUDED last\n", 'command, body');
unlike($head, qr/Content-Length/i, 'command, no length');
ok($ended, 'command, last chunk');

($head, $during, $body, $ended) = get($t, '/early.html');

like($during, qr/first/, 'closed early, first part before the rest');
like($body, qr/^first<b>\nmore INCLUDED last\n$/, 'closed early, body');
ok(!$ended, 'closed early, no last chunk');

is(http_content(http_get('/file/t.html')), "${file}INCLUDED tail\n",
	'file with a command');
is(http_content(http_get('/file/plain.html')), $file, 'file without a command');

(undef, undef, $body, $ended) = get($t, '/file/t.html');

is($body, "${file}INCLUDED tail\n", 'file with a command, chunked');
ok($ended, 'file with a command, last chunk');

unlike(http_get('/file/t.html'), qr/^Last-Modified:/mi,
	'ssi_last_modified off');
like(http_get('/kept/t.html'),
	qr/^Last-Modified: Tue, 29 Sep 1970 06:00:00 GMT\x0d$/m,
	'ssi_last_modified on');
is(http_content(http_get('/file/errmsg.html')),
	'[an error occurred while processing the directive]|one|one|two',
	'config errmsg');

sub get {
	my ($t, $uri) = @_;

	my $s = http("GET $uri HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Connection: close" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', '');
	while ($sel->can_read(3)) {
		$s->sysread($buf, 65536, length $buf) or last;
		last if $buf =~ /first/;
	}
	$during = $buf if $buf =~ /first/;

	$t->write_file('seen' . ($uri =~ s!/!_!gr), '');

	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
	}

	my ($head, $data) = split /\x0d\x0a\x0d\x0a/, $buf, 2;
	my ($body, $ended) = ('', 0);

	while (defined $data && $data =~ /\G([0-9a-f]+)\x0d\x0a/gc) {
		my ($n, $at) = (hex $1, pos $data);
		$ended = 1, last unless $n;
		$body .= substr($data, $at, $n);
		pos($data) = $at + $n + 2;
	}

	return ($head, $during, $body, $ended);
}

sub http_daemon {
	my ($port, $dir, $command) = @_;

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

		my $first = "first<b>\n";
		my $last = $uri =~ /plain/ ? "last\n" : "more $command last\n";
		my $length = length($first . $last) + ($uri =~ /early/ ? 10 : 0);

		print $client "HTTP/1.1 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF
			. "ETag: \"x\"" . CRLF
			. "Last-Modified: Mon, 28 Sep 1970 06:00:00 GMT" . CRLF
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
