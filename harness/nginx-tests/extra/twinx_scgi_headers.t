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

my $t = Test::Nginx->new()->has(qw/http scgi/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  status  '$uri $status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /target {
            return 200 "target\n";
        }

        location /plain {
            scgi_pass 127.0.0.1:8081;
        }

        location /hide {
            scgi_pass 127.0.0.1:8081;
            scgi_hide_header X-Secret;
        }

        location /pass {
            scgi_pass 127.0.0.1:8081;
            scgi_pass_header X-Accel-Expires;
        }

        location /redirect {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE redirect;
        }

        location /ignore {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE redirect;
            scgi_ignore_headers X-Accel-Redirect;
        }

        location /noheaders {
            scgi_pass 127.0.0.1:8081;
            scgi_pass_request_headers off;
        }

        location /nobody {
            scgi_pass 127.0.0.1:8081;
            scgi_pass_request_body off;
        }

        location /error {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE error;
            error_page 404 /target;
        }

        location /intercept {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE error;
            scgi_intercept_errors on;
            error_page 404 /target;
        }

        location /range {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE range;
        }

        location /force {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE range;
            scgi_force_ranges on;
        }

        location /abort {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE slow;
            access_log %%TESTDIR%%/abort.log status;
        }

        location /noabort {
            scgi_pass 127.0.0.1:8081;
            scgi_param MODE slow;
            scgi_ignore_client_abort on;
            access_log %%TESTDIR%%/abort.log status;
        }

        location /store/ {
            root %%TESTDIR%%;
            try_files $uri @store;
        }

        location @store {
            root %%TESTDIR%%;
            scgi_pass 127.0.0.1:8081;
            scgi_store on;
        }

        location /nostore/ {
            root %%TESTDIR%%;
            try_files $uri @nostore;
        }

        location @nostore {
            scgi_pass 127.0.0.1:8081;
        }

        location /access/ {
            root %%TESTDIR%%;
            scgi_pass 127.0.0.1:8081;
            scgi_store on;
            scgi_store_access user:rw group:rw all:r;
        }
    }
}

EOF

my $d = $t->testdir();
mkdir("$d/$_") for qw/store nostore access/;

$t->run_daemon(\&scgi_daemon, port(8081));
$t->plan(20)->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

like(http_get('/plain'), qr/^X-Secret: s\x0d$/m, 'no hide header');
unlike(http_get('/hide'), qr/X-Secret/, 'hide header');
unlike(http_get('/plain'), qr/X-Accel-Expires/, 'no pass header');
like(http_get('/pass'), qr/^X-Accel-Expires: 10\x0d$/m, 'pass header');

like(http_get('/redirect'), qr/ 200 .*\x0d\x0a\x0d\x0atarget\n$/s,
	'no ignore headers');
like(http_get('/ignore'), qr/ 200 .*\x0d\x0a\x0d\x0ahdr:none /s,
	'ignore headers');

like(get_foo('/plain'), qr/hdr:bar /, 'pass request headers');
like(get_foo('/noheaders'), qr/hdr:none /, 'no pass request headers');

like(post('/plain'), qr/ 200 .*body:hello\n/s, 'pass request body');
like(post('/nobody'), qr/ 200 .*body:\n/s, 'no pass request body');

like(http_get('/error'), qr/ 404 .*upstream 404\n$/s, 'no intercept errors');
like(http_get('/intercept'), qr/ 404 .*\x0d\x0a\x0d\x0atarget\n$/s,
	'intercept errors');

like(range('/range'), qr/ 200 .*\x0d\x0a\x0d\x0a0123456789$/s,
	'no force ranges');
like(range('/force'), qr/ 206 .*\x0d\x0a\x0d\x0a234$/s, 'force ranges');

abort('/abort');
abort('/noabort');

my $log = wait_log($t, qr!^/abort \d+$!m, qr!^/noabort \d+$!m);
like($log, qr!^/abort 499$!m, 'no ignore client abort');
like($log, qr!^/noabort 200$!m, 'ignore client abort');

my $first = body(http_get('/store/file'));
is(body(http_get('/store/file')), $first, 'store');
isnt(body(http_get('/nostore/file')), body(http_get('/nostore/file')),
	'no store');

http_get('/access/file');

is(sprintf('%04o', (stat("$d/store/file"))[2] & 07777), '0600',
	'store access default');
is(sprintf('%04o', (stat("$d/access/file"))[2] & 07777), '0664',
	'store access');

sub body {
	my ($r) = @_;
	return '' unless defined $r;
	$r =~ s/.*?\x0d\x0a\x0d\x0a//s;
	return $r;
}

sub get_foo {
	my ($uri) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
X-Foo: bar

EOF
}

sub post {
	my ($uri) = @_;
	return http(<<EOF . 'hello');
POST $uri HTTP/1.0
Host: localhost
Content-Length: 5

EOF
}

sub range {
	my ($uri) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=2-4

EOF
}

sub wait_log {
	my ($t, @lines) = @_;
	my $log = '';

	for (1 .. 200) {
		$log = $t->read_file('abort.log');
		last unless grep { $log !~ $_ } @lines;
		select undef, undef, undef, 0.05;
	}

	return $log;
}

sub abort {
	my ($uri) = @_;
	my $s = http(<<EOF, start => 1);
GET $uri HTTP/1.0
Host: localhost

EOF
	select undef, undef, undef, 0.3;
	close $s;
}

sub scgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $count = 0;

	while (my $client = $server->accept()) {
		$count++;

		my $len = '';
		my $ok = 1;
		while (1) {
			my $c = readn($client, 1);
			unless (defined $c) { $ok = 0; last; }
			last if $c eq ':';
			$len .= $c;
		}

		my $headers = $ok ? readn($client, $len + 1) : undef;
		unless (defined $headers) {
			close $client;
			next;
		}

		my %h = split /\x00/, substr($headers, 0, $len);
		my $n = $h{CONTENT_LENGTH} || 0;
		my $body = $n ? read_body($client, $n) : '';

		my $mode = $h{MODE} || '';

		if ($mode eq 'error') {
			print $client "Status: 404 Not Found\r\n"
				. "Content-Type: text/plain\r\n\r\n"
				. "upstream 404\n";

		} elsif ($mode eq 'range') {
			print $client "Status: 200 OK\r\n"
				. "Content-Type: text/plain\r\n"
				. "Content-Length: 10\r\n\r\n"
				. "0123456789";

		} else {
			sleep 1 if $mode eq 'slow';

			print $client "Status: 200 OK\r\n"
				. "Content-Type: text/plain\r\n"
				. "X-Secret: s\r\n"
				. "X-Accel-Expires: 10\r\n"
				. ($mode eq 'redirect'
					? "X-Accel-Redirect: /target\r\n" : '')
				. "\r\n"
				. 'hdr:' . ($h{HTTP_X_FOO} // 'none')
				. " count:$count len:$n body:$body\n";
		}

		close $client;
	}
}

sub read_body {
	my ($s, $n) = @_;
	my $sel = IO::Select->new($s);
	my $buf = '';
	while (length $buf < $n && $sel->can_read(0.5)) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		last unless $got;
	}
	return $buf;
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
