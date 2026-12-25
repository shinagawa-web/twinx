#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Digest::MD5 qw/md5_hex/;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @sizes = (0, 1000, 32768, 65535, 65536, 3 * 1024 * 1024);

my $t = Test::Nginx->new()->has(qw/http fastcgi upstream_keepalive/)
	->plan(3 * @sizes);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream next {
        server 127.0.0.1:8082 max_fails=0;
        server 127.0.0.1:8081 backup;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        client_max_body_size 8m;
        client_body_buffer_size 1k;

        fastcgi_param REQUEST_URI $request_uri;
        fastcgi_param CONTENT_LENGTH $content_length;

        location / {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /only/ {
            client_body_in_file_only clean;
            fastcgi_pass 127.0.0.1:8081;
        }

        location /next/ {
            fastcgi_pass next;
            fastcgi_next_upstream error;
        }
    }
}

END

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run_daemon(\&closing_daemon, port(8082));
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

for my $uri ('/', '/only/', '/next/') {
	for my $size (@sizes) {
		my $body = body($size);
		like(put($uri, $body), qr/^\Q$size @{[md5_hex($body)]} 1\E$/m,
			"$uri $size");
	}
}

sub body {
	my ($size) = @_;
	my $line = join '', map { sprintf '%07d ', $_ } 0 .. $size / 8;
	return substr($line, 0, $size);
}

sub put {
	my ($uri, $body) = @_;
	return http("PUT $uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
		. 'Content-Length: ' . length($body) . "\x0d\x0a\x0d\x0a" . $body);
}

sub record {
	my ($type, $id, $content) = @_;
	return pack('CCnnCx', 1, $type, $id, length $content, 0) . $content;
}

sub listening {
	my ($port) = @_;
	return IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";
}

sub closing_daemon {
	my ($port) = @_;
	my $server = listening($port);

	while (my $s = $server->accept()) {
		$s->sysread(my $got, 1);
		$s->close();
	}
}

sub fastcgi_daemon {
	my ($port) = @_;
	my $server = listening($port);

	local $SIG{PIPE} = 'IGNORE';

	while (my $s = $server->accept()) {
		my ($got, $body, $ends, $id) = ('', '', 0, 1);

		while (!$ends && $s->sysread($got, 65536, length $got)) {
			while (length $got >= 8) {
				(undef, my $type, $id, my $length, my $padding) =
					unpack('CCnnC', $got);
				last if length $got < 8 + $length + $padding;

				$body .= substr($got, 8, $length) if $type == 5;
				$ends++ if $type == 5 && $length == 0;
				substr($got, 0, 8 + $length + $padding, '');
			}
		}

		if ($ends) {
			my $in = '';
			vec($in, fileno($s), 1) = 1;
			$ends++ if select($in, undef, undef, 0.05) && $s->sysread($got, 1);

			$s->syswrite(record(6, $id, "Content-Type: text/plain\x0d\x0a"
				. "\x0d\x0a" . length($body) . ' ' . md5_hex($body)
				. " $ends\n")
				. record(6, $id, '')
				. record(3, $id, pack('NCx3', 0, 0)));
		}

		$s->close();
	}
}
