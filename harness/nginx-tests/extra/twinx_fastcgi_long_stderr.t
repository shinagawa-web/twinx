#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi/)->plan(17);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_buffer_size 1k;
    fastcgi_buffers 8 1k;
    fastcgi_param REQUEST_URI $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /caught {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_catch_stderr late;
        }
    }
}

END

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $name (qw/ long several padded split dots empty /) {
	my $r = http_get("/$name");
	like($r, qr!^HTTP/1\.1 200 .*\x0d\x0a\x0d\x0aanswer$!s, "$name: answer");
}

like(http_get('/caught'), qr!^HTTP/1\.1 502 !, 'caught: status');
like(http_get('/header'), qr!^HTTP/1\.1 502 !, 'long header: status');

like(http_get('/full'), qr!^HTTP/1\.1 502 !,
	'padding at the end of the buffer: status');

$t->stop();

is_deeply(said($t, 'long'), [ 'a' x 1016, 'a' x 1024, 'a' x 960 ],
	'long: messages');
is_deeply(said($t, 'several'), [ 'a' x 1016, 'a' x 984, 'b' x 32,
	'b' x 1024, 'b' x 944 ], 'several: messages');
is_deeply(said($t, 'padded'), [ 'a' x 1001, '', 'b' x 1024, 'b' x 976 ],
	'padded: messages');
is_deeply(said($t, 'split'), [ '', 'a' x 500, 'a' x 1024, 'a' x 476 ],
	'split: messages');
is_deeply(said($t, 'dots'), [ 'dots' ], 'dots: message');
is_deeply(said($t, 'empty'), [], 'empty: no message');
is_deeply(said($t, 'caught'), [ 'a' x 1016, 'a' x 984 . 'late' ],
	'caught: messages');
unlike($t->read_file('error.log'), qr/too big header[^\n]*GET \/(?!header |full )/,
	'no too big header');

sub said {
	my ($t, $name) = @_;
	return [ $t->read_file('error.log')
		=~ m!FastCGI sent in stderr: "([^"]*)" while reading response header from upstream[^\n]*GET /$name !g ];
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

	my $answer = record(6, "Content-Type: text/plain\x0a\x0aanswer")
		. record(3, "\0" x 8);
	my $long = record(7, 'a' x 2000);

	my %parts = (
		long => [ record(7, 'a' x 3000) . $answer ],
		several => [ $long . record(7, 'b' x 2000) . $answer ],
		padded => [ record(7, 'a' x 1001) . record(7, 'b' x 2000)
			. $answer ],
		full => [ record(7, 'a' x 1011) . $answer ],
		split => [ substr($long, 0, 8), substr($long, 8, 500),
			substr($long, 508) . $answer ],
		dots => [ record(7, "dots. .\x0d\x0a") . $answer ],
		empty => [ record(7, '') . $answer ],
		caught => [ record(7, 'a' x 2000 . 'late') . $answer ],
		header => [ $long . record(6, 'X-Big: ' . 'h' x 2000
			. "\x0a\x0a") ],
	);

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $request = '';
		while ($request !~ /\x01\x05\x00\x01\x00\x00.\x00\z/s) {
			$client->sysread($request, 4096, length $request) or last;
		}

		my ($name) = $request =~ m!/(\w+)!;
		next unless defined $name;

		for my $part (@{$parts{$name}}) {
			print $client $part;
			select undef, undef, undef, 0.2;
		}
		close $client;
	}
}
