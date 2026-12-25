#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @uris = qw/proxy next mirror fastcgi scgi uwsgi/;

my $t = Test::Nginx->new()
	->has(qw/http proxy fastcgi scgi uwsgi mirror upstream_keepalive/)
	->plan(4 * @uris + 1);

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

        client_body_buffer_size 1k;
        client_body_in_file_only on;
        client_body_temp_path %%TESTDIR%%/body;

        location /proxy {
            proxy_pass http://127.0.0.1:8081;
        }

        location /next {
            proxy_pass http://next;
        }

        location /mirror {
            mirror /copy;
            proxy_pass http://127.0.0.1:8081;
        }

        location /copy {
            internal;
            proxy_pass http://127.0.0.1:8084;
        }

        location /fastcgi {
            fastcgi_pass 127.0.0.1:8083;
            fastcgi_param CONTENT_LENGTH $content_length;
        }

        location /scgi {
            scgi_pass 127.0.0.1:8081;
            scgi_param CONTENT_LENGTH $content_length;
        }

        location /uwsgi {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_param CONTENT_LENGTH $content_length;
        }
    }
}

END

my $d = $t->testdir();

$t->run_daemon(\&daemon, port(8081), \&plain);
$t->run_daemon(\&daemon, port(8082), sub { '' });
$t->run_daemon(\&daemon, port(8083), \&fastcgi);
$t->run_daemon(\&daemon, port(8084), \&plain, "$d/copied");
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081 .. 8084;

for my $uri (@uris) {
	my $s = http("PUT /$uri HTTP/1.0\x0d\x0aHost: localhost\x0d\x0a"
		. "Content-Length: 40000\x0d\x0a\x0d\x0a" . 'Z' x 20000, start => 1);

	my @files;
	for (1 .. 50) {
		last if @files = files($d);
		select undef, undef, undef, 0.1;
	}

	is(unlink(@files), 1, "$uri file removed");
	is(held($d), 1, "$uri one descriptor");
	like(http('Z' x 20000, socket => $s), qr/ 200 .*body=40000$/s,
		"$uri whole body");

	for (1 .. 50) {
		last if !held($d);
		select undef, undef, undef, 0.1;
	}

	is(held($d), 0, "$uri descriptor closed");
}

$t->waitforfile("$d/copied");
is($t->read_file('copied'), 'body=40000', 'mirror copy whole body');

sub files {
	my ($d) = @_;
	return grep { -f } glob "$d/body/*";
}

sub held {
	my ($d) = @_;
	return scalar grep { (readlink($_) // '') =~ m!^\Q$d\E/body/! }
		glob '/proc/[0-9]*/fd/*';
}

sub plain {
	my ($text) = @_;
	return "HTTP/1.0 200 OK\x0d\x0a\x0d\x0a$text";
}

sub record {
	my ($type, $content) = @_;
	return pack('CCnnCx', 1, $type, 1, length $content, 0) . $content;
}

sub fastcgi {
	my ($text) = @_;
	return record(6, "Status: 200 OK\x0d\x0a\x0d\x0a$text")
		. record(6, '') . record(3, "\0" x 8);
}

sub daemon {
	my ($port, $answer, $copy) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $s = $server->accept()) {
		my $got = '';

		while (IO::Select->new($s)->can_read(0.5)) {
			$s->sysread($got, 65536, length $got) or last;
		}

		if (length $got) {
			my $text = 'body=' . ($got =~ tr/Z//);

			if ($copy) {
				open my $f, '>', "$copy.new" or die "open: $!\n";
				print $f $text;
				close $f;
				rename "$copy.new", $copy;
			}

			$s->syswrite($answer->($text));
		}

		$s->close();
	}
}
