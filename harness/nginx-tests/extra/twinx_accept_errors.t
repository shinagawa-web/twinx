#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_start /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http stream stream_ssl_preread/)->plan(7);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

worker_rlimit_nofile 40;

events {
    worker_connections 128;
}

http {
    %%TEST_GLOBALS_HTTP%%

    error_log %%TESTDIR%%/http.log;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_log %%TESTDIR%%/default.log crit;
        error_log %%TESTDIR%%/alert.log alert;

        location / {
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:8080;
        server_name  other;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    error_log %%TESTDIR%%/stream.log;

    server {
        listen       127.0.0.1:8081;
        ssl_preread  on;
        return       ok;
    }
}

END

$t->run();

exhaust(8080);
like(get_ok(), qr/ 200 .*ok$/s, 'connections are taken again');

exhaust(8081);
like(get_ok(), qr/ 200 .*ok$/s, 'connections are taken again after stream');

$t->stop();

between(failures($t, 'default.log'), 'http');
between(failures($t, 'stream.log'), 'stream');
is(failures($t, 'alert.log'), 0, 'not in a log of a higher level');
is(failures($t, 'http.log'), 0, 'not in the log of another server');
is(failures($t, 'error.log'), 0, 'not in the main log');

sub exhaust {
	my ($port) = @_;
	my @held = map {
		IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port($port))
			or die "connect: $!";
	} 1 .. 45;
	select undef, undef, undef, 0.8;
}

sub get_ok {
	my $s = http_start("GET / HTTP/1.0\r\n\r\n");
	my $buf = '';
	my $select = IO::Select->new($s);
	1 while $select->can_read(2) && $s->sysread($buf, 65536, length $buf);
	return $buf;
}

sub failures {
	my ($t, $name) = @_;
	my @lines = $t->read_file($name) =~
		/ \[crit\] \d+#\d+: accept4\(\) failed \(24: Too many open files\)$/mg;
	return scalar @lines;
}

sub between {
	my ($n, $name) = @_;
	ok($n >= 2 && $n <= 4, "$name failures are logged, with a delay") or diag("$n lines");
}
