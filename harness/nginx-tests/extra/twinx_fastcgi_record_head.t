#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(17);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    fastcgi_buffer_size 4k;
    fastcgi_buffers 8 4k;
    fastcgi_param REQUEST_URI $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain/ {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /unbuffered/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_buffering off;
        }

        location /cached/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_key $request_uri;
            fastcgi_cache_valid 1m;
        }
    }
}

END

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $how (qw/ plain unbuffered cached /) {
	for my $what (qw/ together split /) {
		my $r = http_get("/$how/$what");
		like($r, qr!^HTTP/1\.1 200 !, "$how, $what: status");
		is(body($r), 'b' x 6000, "$how, $what: body");
	}
}

is(body(http_get('/plain/padding')), 'b' x 4063,
	'padding beyond the buffer: body');

like(http_get('/plain/long'), qr!^HTTP/1\.1 502 !, 'long head: status');
like(http_get('/plain/longsplit'), qr!^HTTP/1\.1 502 !,
	'long head in two records: status');

$t->stop();

my $log = $t->read_file('error.log');
my $big = 'upstream sent too big header while reading response header'
	. ' from upstream';
like($log, qr!\Q$big\E[^\n]*GET /plain/long !, 'long head: message');
like($log, qr!\Q$big\E[^\n]*GET /plain/longsplit !,
	'long head in two records: message');

sub body {
	my ($r) = @_;
	my ($body) = ($r // '') =~ /\x0d\x0a\x0d\x0a(.*)\z/s;
	return $body // '';
}

sub record {
	my ($type, $content) = @_;
	my $pad = -length($content) % 8;
	return pack('CCnnCC', 1, $type, 1, length($content), $pad, 0)
		. $content . "\0" x $pad;
}

sub fastcgi_daemon {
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

	my $type = "Content-Type: text/plain\x0a";
	my $short = "$type\x0a" . 'b' x 6000;
	my $long = $type . 'X-Big: ' . 'h' x 5000 . "\x0a\x0a" . 'END';

	my %records = (
		together => [ $short ],
		split => [ substr($short, 0, 8), substr($short, 8) ],
		padding => [ "$type\x0a" . 'b' x 4063 ],
		long => [ $long ],
		longsplit => [ substr($long, 0, 3000), substr($long, 3000) ],
	);

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $request = '';
		while ($request !~ /\x01\x05\x00\x01\x00\x00.\x00\z/s) {
			$client->sysread($request, 4096, length $request) or last;
		}

		my ($name) = $request =~ m!/(?:plain|unbuffered|cached)/(\w+)!;
		next unless defined $name;

		print $client join('', map { record(6, $_) } @{$records{$name}})
			. record(3, "\0" x 8);
		close $client;
	}
}
