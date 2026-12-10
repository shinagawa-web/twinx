#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;

my @refused = (
	['http', 'access_log off combined;', 'combined'],
	['http server', 'access_log off if=$nosuch x;', 'if=$nosuch'],
	['http location', 'access_log off off;', 'off'],
	['http if', 'access_log off buffer=4k;', 'buffer=4k'],
	['http limit_except', 'access_log off x;', 'x'],
	['stream', 'access_log off test;', 'test'],
	['stream server', 'access_log off if=$nosuch x;', 'if=$nosuch'],
);

my $t = Test::Nginx->new()->has(qw/http rewrite stream stream_return/)
	->plan(40);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format test $request_method:$uri;
    access_log %%TESTDIR%%/http.log test;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /first {
            access_log off;
            access_log %%TESTDIR%%/first.log test;
        }

        location /last {
            access_log %%TESTDIR%%/last.log test;
            access_log off;

            location /last/child { }

            location /last/own {
                access_log %%TESTDIR%%/own.log test;
            }
        }

        location /twice {
            access_log off;
            access_log %%TESTDIR%%/twice.log test;
            access_log off;
        }

        location /if {
            access_log %%TESTDIR%%/if.log test;

            if ($arg_a) {
                access_log %%TESTDIR%%/if_a.log test;
                access_log off;
            }
        }

        location /in {
            access_log off;
            access_log %%TESTDIR%%/in.log test;

            if ($arg_a) {
                set $x 1;
            }

            if ($arg_b) {
                access_log %%TESTDIR%%/in_b.log test;
            }
        }

        location /except {
            access_log %%TESTDIR%%/except.log test;

            limit_except GET {
                access_log off;
                access_log %%TESTDIR%%/except_off.log test;
            }
        }

        location /variable {
            access_log off;
            access_log %%TESTDIR%%/variable$uri.log test;
        }

        location / { }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format test $status;
    access_log %%TESTDIR%%/stream.log test;

    server {
        listen      127.0.0.1:8081;
        return      first;
        access_log  off;
        access_log  %%TESTDIR%%/s_first.log test;
    }

    server {
        listen      127.0.0.1:8082;
        return      last;
        access_log  %%TESTDIR%%/s_last.log test;
        access_log  off;
    }

    server {
        listen      127.0.0.1:8083;
        return      parent;
    }
}

EOF

mkdir($t->testdir() . '/variable');

$t->run();

http_get($_) for qw{/first /last /last/child /last/own /twice /if /if?a=1
	/in /in?a=1 /in?b=1 /except /variable /parent};
http("POST /except HTTP/1.0\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n");

is(stream('127.0.0.1:' . port(8081))->read(), 'first', 'stream off first');
is(stream('127.0.0.1:' . port(8082))->read(), 'last', 'stream off last');
is(stream('127.0.0.1:' . port(8083))->read(), 'parent', 'stream parent');

$t->stop();

is(logged($t, 'http.log'), "GET:/parent\n", 'http log of the parent');
is(logged($t, 'first.log'), '', 'off first');
is(logged($t, 'last.log'), '', 'off last, also in a child');
is(logged($t, 'own.log'), "GET:/last/own\n", 'child with its own log');
is(logged($t, 'twice.log'), '', 'off twice');
is(logged($t, 'if.log'), "GET:/if\n", 'location around an if with off');
is(logged($t, 'if_a.log'), '', 'if with off');
is(logged($t, 'in.log'), '', 'off inherited by an if');
is(logged($t, 'in_b.log'), "GET:/in\n", 'if with its own log');
is(logged($t, 'except.log'), "GET:/except\n", 'location around limit_except');
is(logged($t, 'except_off.log'), '', 'limit_except with off');
ok(!-e $t->testdir() . '/variable/variable.log', 'name with a variable');
is(logged($t, 'stream.log'), "200\n", 'stream log of the parent');
is(logged($t, 's_first.log'), '', 'stream log with off first');
is(logged($t, 's_last.log'), '', 'stream log with off last');

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    access_log off;
    log_format test $uri;
    access_log %%TESTDIR%%/top.log test;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / { }

        location /own {
            access_log %%TESTDIR%%/top_own.log test;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format test $status;
    access_log %%TESTDIR%%/s_top.log test;
    access_log off;

    server {
        listen      127.0.0.1:8081;
        return      top;
    }

    server {
        listen      127.0.0.1:8082;
        return      own;
        access_log  %%TESTDIR%%/s_top_own.log test;
    }
}

EOF

$t->run();

http_get('/');
http_get('/own');

is(stream('127.0.0.1:' . port(8081))->read(), 'top', 'stream off on top');
is(stream('127.0.0.1:' . port(8082))->read(), 'own', 'stream own log');

$t->stop();

is(logged($t, 'top.log'), '', 'off in http');
is(logged($t, 'top_own.log'), "/own\n", 'own log under off in http');
is(logged($t, 's_top.log'), '', 'off in stream');
is(logged($t, 's_top_own.log'), "200\n", 'own log under off in stream');

my $d = $t->testdir();

like(said($t), qr/test is successful/, 'accepted');

for my $case (@refused) {
	my ($place, $line, $parameter) = @$case;
	my ($err, $at) = said($t, $place, $line);
	like($err, qr/\[emerg\] (?:\d+#\d+: )?invalid parameter "\Q$parameter\E" in \Q$d\E\/test\.conf:$at$/m,
		"$line in $place");
}

my ($err, $at) = said($t, 'http location',
	'access_log off; access_log none/a.log nosuch;');
like($err, qr/unknown log format "nosuch" in \Q$d\E\/test\.conf:$at$/m,
	'unknown format beside off');

($err) = said($t, 'http location', "access_log off; access_log $d/none/a.log;");
like($err, qr/\[emerg\] .*open\(\) "\Q$d\E\/none\/a\.log" failed/,
	'failing file beside off in http');

($err) = said($t, 'stream server',
	"access_log $d/none/b.log test; access_log off;");
like($err, qr/\[emerg\] .*open\(\) "\Q$d\E\/none\/b\.log" failed/,
	'failing file beside off in stream');

for my $case (
	['stream', 'access_log a.log;', 'log format is not specified'],
	['stream server', 'access_log a.log;', 'log format is not specified'],
	['stream server', 'access_log $remote_addr.log;', 'log format is not specified'],
	['stream server', 'access_log a.log buffer=4k;', 'unknown log format "buffer=4k"'],
	['stream server', 'access_log a.log if=$status;', 'unknown log format "if=$status"'],
) {
	my ($place, $line, $message) = @$case;
	my ($err, $at) = said($t, $place, $line);
	like($err, qr/\[emerg\] (?:\d+#\d+: )?\Q$message\E in \Q$d\E\/test\.conf:$at$/m,
		"$line in $place");
}

sub logged {
	my ($t, $name) = @_;
	return -e $t->testdir() . "/$name" ? $t->read_file($name) : 'no file';
}

sub said {
	my ($t, $place, $line) = @_;
	my $d = $t->testdir();

	my $conf = <<'EOF';
%%TEST_GLOBALS%%
events {
}
http {
    %%TEST_GLOBALS_HTTP%%
    # http
    server {
        listen 127.0.0.1:8080;
        # http server
        location / {
            # http location
            if ($arg_a) {
                # http if
            }
            limit_except GET {
                # http limit_except
            }
        }
    }
}
stream {
    %%TEST_GLOBALS_STREAM%%
    log_format test $status;
    # stream
    server {
        listen 127.0.0.1:8081;
        return ok;
        # stream server
    }
}
EOF

	$conf =~ s/# \Q$place\E$/$line/m if $place;
	$t->write_file_expand('test.conf', $conf);

	my @lines = split /\n/, $t->read_file('test.conf');
	my ($at) = $place ? grep { index($lines[$_], $line) >= 0 } 0 .. $#lines : 0;

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>', '/dev/null';
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'test.log', '-t')
			or POSIX::_exit(1);
	}

	for (1 .. 500) {
		last if waitpid($pid, WNOHANG) != 0;
		select undef, undef, undef, 0.01;
	}

	unlink "$d/nginx.pid";

	my $err = $t->read_file('test.err');
	return wantarray ? ($err, $at + 1) : $err;
}
