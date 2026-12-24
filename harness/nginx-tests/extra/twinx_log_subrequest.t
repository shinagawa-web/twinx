#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http addition auth_request map mirror proxy ssi/)
	->plan(14);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format f '$uri $status $request_uri $request_method';
    log_format up '$uri $status $upstream_status $upstream_addr '
                  '$upstream_response_length $upstream_bytes_received '
                  '$upstream_bytes_sent $upstream_connect_time '
                  '$upstream_header_time $upstream_response_time '
                  '$sent_http_content_type';

    map $upstream_status $answered {
        200 1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;
        access_log %%TESTDIR%%/a.log f;

        location /a/ {
            auth_request /yes;
        }
        location /b/ {
            auth_request /no;
        }
        location /c/ {
            log_subrequest on;
            auth_request /quiet;
        }
        location = /yes {
            log_subrequest on;
            return 204;
        }
        location = /no {
            log_subrequest on;
            return 401;
        }
        location = /quiet {
            return 204;
        }

        location /m/ {
            access_log off;
            mirror /up/mirror;
        }
        location /u/ {
            access_log off;
            auth_request /up/auth;
        }
        location /n/ {
            access_log off;
            mirror /stored/mirror;
        }
        location /v/ {
            access_log off;
            auth_request /stored/auth;
        }
        location /s/ {
            access_log off;
            ssi on;
        }
        location /p/ {
            access_log off;
            add_after_body /up/addition;
        }
        location /up/ {
            log_subrequest on;
            access_log %%TESTDIR%%/up.log up if=$answered;
            proxy_pass http://127.0.0.1:8081;
        }
        location /stored/ {
            log_subrequest on;
            access_log %%TESTDIR%%/up.log up if=$answered;
            proxy_store %%TESTDIR%%$uri;
            proxy_pass http://127.0.0.1:8081;
        }
    }
}

END

my $d = $t->testdir();

for my $n (qw/ a b c m n p u v /) {
	mkdir "$d/$n";
	$t->write_file("$n/x.html", $n);
}

mkdir "$d/s";
$t->write_file('s/x.html', 'x<!--#include virtual="/up/ssi" -->'
	. '<!--#include virtual="/up/set" set="v" --><!--#echo var="v" -->');

my $answer = "HTTP/1.1 200 OK\r\nContent-Type: text/x-up\r\n"
	. "Content-Length: 4\r\nConnection: close\r\n\r\nbody";

$t->run_daemon(\&http_daemon, port(8081), $answer);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

like(http_get('/a/x.html?q=1'), qr/^HTTP\/1\.1 200 .*a$/s,
	'auth_request 204, let through');
like(http_get('/b/x.html'), qr/^HTTP\/1\.1 401 /, 'auth_request 401, denied');
like(http_get('/c/x.html'), qr/^HTTP\/1\.1 200 .*c$/s,
	'log_subrequest on at the main request only, let through');
like(http_head('/a/x.html'), qr/^HTTP\/1\.1 200 /, 'HEAD, let through');

like(http_get('/m/x.html') . http_get('/u/x.html') . http_get('/s/x.html')
	. http_get('/p/x.html') . http_get('/n/x.html') . http_get('/v/x.html'),
	qr/\x0d\x0am.*\x0d\x0au.*xbodybody.*\x0d\x0a.*pbody.*\x0d\x0an.*\x0d\x0av/s,
	'subrequests passed to an upstream');

$t->stop();
$t->stop_daemons();

is($t->read_file('a.log'), <<'END', 'access log lines');
/yes 204 /a/x.html?q=1 GET
/a/x.html 200 /a/x.html?q=1 GET
/no 401 /b/x.html GET
/b/x.html 401 /b/x.html GET
/c/x.html 200 /c/x.html GET
/yes 204 /a/x.html HEAD
/a/x.html 200 /a/x.html HEAD
END

my $log = $t->read_file('up.log');
my ($addr, $length) = ('127.0.0.1:' . port(8081), length($answer));
my $time = qr/\d+\.\d{3}/;

for (
	['/up/mirror', 0], ['/up/auth', 0], ['/up/ssi', 4], ['/up/set', 4],
	['/up/addition', 4], ['/stored/mirror', 4], ['/stored/auth', 4]
) {
	my ($uri, $n) = @$_;
	like($log, qr!^$uri 200 200 $addr $n $length [1-9]\d* $time $time $time text/x-up$!m,
		"upstream variables of a subrequest, $uri");
}

is(scalar(split(/\n/, $log)), 7, 'one line for each subrequest');

sub http_daemon {
	my ($port, $answer) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		while (<$client>) {
			last if /^\x0d?\x0a?$/;
		}

		print $client $answer;
		close $client;
	}
}
