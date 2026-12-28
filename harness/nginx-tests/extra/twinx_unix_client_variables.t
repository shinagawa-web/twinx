#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use IO::Socket::UNIX;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy realip rewrite unix stream stream_realip stream_return/)
	->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen  unix:%%TESTDIR%%/stream.sock;
        return  "$binary_remote_addr|$realip_remote_addr";
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        listen       unix:%%TESTDIR%%/http.sock;
        server_name  localhost;

        location /binary {
            return 200 $binary_remote_addr;
        }

        location /realip {
            return 200 $realip_remote_addr;
        }

        location /changed {
            set_real_ip_from unix:;
            real_ip_header   X-Real-IP;
            proxy_pass       http://127.0.0.1:8081;
            proxy_set_header X-Seen "$realip_remote_addr|$proxy_add_x_forwarded_for";
        }

        location /proxy {
            proxy_pass       http://127.0.0.1:8081;
            proxy_set_header X-Seen $proxy_add_x_forwarded_for;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 $http_x_seen;
        }
    }
}

EOF

$t->run();

is(get($t, '/binary'), 'unix:', 'binary_remote_addr');
is(get($t, '/realip'), 'unix:', 'realip_remote_addr');
is(get($t, '/proxy'), 'unix:', 'proxy_add_x_forwarded_for');
is(get($t, '/proxy', 'X-Forwarded-For: 192.0.2.1'), '192.0.2.1, unix:',
	'proxy_add_x_forwarded_for added');
is(get($t, '/changed'), 'unix:|unix:', 'realip without header');
is(get($t, '/changed', 'X-Real-IP: 192.0.2.9'), 'unix:|192.0.2.9',
	'realip changed');
is(http_get('/binary') =~ /\x0d\x0a\x0d\x0a(.*)/s && $1, "\x7f\0\0\1",
	'binary_remote_addr tcp');

is(answer(connected($t, 'stream.sock')), 'unix:|unix:', 'stream');

sub connected {
	my ($t, $name) = @_;
	return IO::Socket::UNIX->new(Peer => $t->testdir() . "/$name")
		|| die "Can't connect to $name: $!\n";
}

sub answer {
	my ($s) = @_;
	local $/;
	local $SIG{ALRM} = sub { die "timeout\n" };
	alarm(8);
	my $r = <$s>;
	alarm(0);
	return $r;
}

sub get {
	my ($t, $uri, @headers) = @_;
	my $s = connected($t, 'http.sock');
	print $s join("\x0d\x0a", "GET $uri HTTP/1.0", 'Host: localhost',
		@headers, '', '');
	my $r = answer($s);
	$r =~ s/.*?\x0d\x0a\x0d\x0a//s;
	return $r;
}
