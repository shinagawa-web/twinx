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

my $t = Test::Nginx->new()->has(qw/http uwsgi rewrite/)->plan(14)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    # nginx sends no uwsgi vars of its own: the responder reads the URI from
    # this one
    uwsgi_param REQUEST_URI $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain {
            uwsgi_pass 127.0.0.1:8081;
        }

        location /hide {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_hide_header X-Secret;
        }

        location /pass {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_pass_header X-Accel-Buffering;
        }

        location /accel {
            uwsgi_pass 127.0.0.1:8081;
        }

        location /accel_ignored {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_ignore_headers X-Accel-Redirect;
        }

        location /redirected {
            return 200 "redirected\n";
        }

        location /intercept/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_intercept_errors on;
            error_page 404 /redirected;
        }

        location /nointercept/ {
            uwsgi_pass 127.0.0.1:8081;
            error_page 404 /redirected;
        }

        location /ranges {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_force_ranges on;
        }

        location /abort/ {
            uwsgi_pass 127.0.0.1:8081;
        }

        location /abort_ignored/ {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_ignore_client_abort on;
        }

        location /string {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_string hello;
        }
    }
}

EOF

$t->run_daemon(\&uwsgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

like(http_get('/plain'), qr/^X-Secret: s\x0d$/m, 'not hidden');
unlike(http_get('/hide'), qr/X-Secret/, 'hide header');
unlike(http_get('/plain'), qr/X-Accel-Buffering/, 'not passed');
like(http_get('/pass'), qr/^X-Accel-Buffering: yes\x0d$/m, 'pass header');

like(http_get('/accel'), qr/ 200 .*\x0d\x0a\x0d\x0aredirected\n$/s,
	'X-Accel-Redirect');
like(http_get('/accel_ignored'), qr/ 200 .*\x0d\x0a\x0d\x0astr: /s,
	'ignore headers');

like(http_get('/intercept/missing'),
	qr/ 404 .*\x0d\x0a\x0d\x0aredirected\n$/s, 'intercept errors');
like(http_get('/nointercept/missing'),
	qr/ 404 .*\x0d\x0a\x0d\x0aupstream 404\n$/s, 'no intercept errors');

like(get_range('/plain'), qr/ 200 .*\x0d\x0a\x0d\x0astr: /s, 'no ranges');
like(get_range('/ranges'), qr/ 206 .*\x0d\x0a\x0d\x0astr:$/s,
	'force ranges');

abort('/abort/x');
like(http_get('/plain'), qr/ abort:closed\n$/, 'client abort');
abort('/abort_ignored/x');
like(http_get('/plain'), qr/ abort:open\n$/, 'ignore client abort');

like(http_get('/plain'), qr/ 200 .*\x0d\x0a\x0d\x0astr: /s, 'no string');
like(http_get('/string'), qr/ 200 .*\x0d\x0a\x0d\x0astr:hello /s, 'string');

sub get_range {
	my ($uri) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
Range: bytes=0-3

EOF
}

sub abort {
	my ($uri) = @_;
	my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080))
		or die "Can't connect to nginx: $!\n";
	print $s "GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n";
	select undef, undef, undef, 0.3;
	close $s;
}

sub uwsgi_daemon {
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

	my $last = 'none';

	while (my $client = $server->accept()) {
		my $h = readn($client, 4);
		next unless defined $h;
		my (undef, $size) = unpack('Cv', $h);
		my $vars = readn($client, $size);
		next unless defined $vars;

		my %vars;
		while (length $vars >= 4) {
			my $kl = unpack('v', $vars);
			last if 2 + $kl + 2 > length $vars;
			my $vl = unpack('v', substr($vars, 2 + $kl, 2));
			last if 4 + $kl + $vl > length $vars;
			my $k = substr($vars, 2, $kl);
			$vars{$k} = substr($vars, 4 + $kl, $vl);
			substr($vars, 0, 4 + $kl + $vl, '');
		}

		my $uri = $vars{REQUEST_URI} // '';
		my $sel = IO::Select->new($client);

		my $tail = $vars;
		if ($uri !~ /abort/) {
			while ($sel->can_read(0.2)) {
				my $got = $client->sysread(my $buf, 1024);
				last unless $got;
				$tail .= $buf;
			}
		}

		if ($uri =~ /abort/) {
			$last = 'open';
			if ($sel->can_read(1)) {
				my $got = $client->sysread(my $buf, 1024);
				$last = 'closed' unless $got;
			}
		}

		my ($status, $body) = ('200 OK', "str:$tail abort:$last\n");
		($status, $body) = ('404 Not Found', "upstream 404\n")
			if $uri =~ /missing/;

		print $client "HTTP/1.0 $status\r\nContent-Type: text/plain\r\n"
			. 'Content-Length: ' . length($body) . "\r\n"
			. "X-Secret: s\r\nX-Accel-Buffering: yes\r\n"
			. ($uri =~ /accel/ ? "X-Accel-Redirect: /redirected\r\n" : '')
			. "\r\n" . $body;

		close $client;
	}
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
