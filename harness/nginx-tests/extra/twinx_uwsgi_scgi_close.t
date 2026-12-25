#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http uwsgi scgi upstream_keepalive/)
	->plan(24)->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream plain {
        server 127.0.0.1:8081;
    }

    upstream keep {
        server 127.0.0.1:8081;
        keepalive 4;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        uwsgi_param CONTENT_LENGTH $content_length;
        uwsgi_param REQUEST_URI $request_uri;
        scgi_param CONTENT_LENGTH $content_length;
        scgi_param REQUEST_URI $request_uri;

        location /uwsgi/plain/ {
            uwsgi_pass plain;
        }

        location /uwsgi/keep/ {
            uwsgi_pass keep;
        }

        location /scgi/plain/ {
            scgi_pass plain;
        }

        location /scgi/keep/ {
            scgi_pass keep;
        }
    }
}

EOF

$t->run_daemon(\&daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

for my $module (qw/uwsgi scgi/) {
	for my $block (qw/plain keep/) {
		for my $frame (qw/length chunked/) {
			my $uri = "/$module/$block/$frame";
			my $first = post($uri);
			like($first, qr/ 200 .*conn\d+/s, "$uri first");
			my $second = post($uri);
			like($second, qr/ 200 .*conn\d+/s, "$uri second");
			isnt(conn($second), conn($first), "$uri connections");
		}
	}
}

sub conn {
	my ($answer) = @_;
	return $answer =~ /(conn\d+)/ ? $1 : 'none';
}

sub post {
	my ($uri) = @_;
	return http(<<EOF . 'abc');
POST $uri HTTP/1.1
Host: localhost
Connection: close
Content-Length: 3

EOF
}

sub daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $select = IO::Select->new($server);
	my ($count, %seen) = (0);

	while (1) {
		my @ready = $select->can_read(0.1);

		for my $c ($select->handles()) {
			my $until = $c != $server && $seen{$c}{until} or next;
			next if time() < $until;
			@ready = grep { $_ != $c } @ready;
			delete $seen{$c};
			$select->remove($c);
			close $c;
		}

		for my $c (@ready) {
			if ($c == $server) {
				my $client = $server->accept() or next;
				$select->add($client);
				$seen{$client} = { n => ++$count, data => '' };
				next;
			}

			my $s = $seen{$c};
			my $got = $c->sysread($s->{data}, 65536,
				length $s->{data});

			if (!$got || $s->{done}) {
				delete $seen{$c};
				$select->remove($c);
				close $c;
				next;
			}

			next unless $s->{data} =~ /abc$/;

			$s->{done} = 1;
			my $chunked = $s->{data} =~ /chunked/;
			$s->{until} = time() + 0.5 if $chunked;
			print $c answer("conn$s->{n}", $chunked);
		}
	}
}

sub answer {
	my ($text, $chunked) = @_;
	my $len = length $text;
	return "HTTP/1.1 200 OK\r\nContent-Length: $len\r\n\r\n$text"
		unless $chunked;
	return "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
		. sprintf("%x\r\n%s\r\n0\r\n\r\n", $len, $text);
}
