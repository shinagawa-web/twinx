#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: the FastCGI header,
# request and store directives of #750 (group B of #724, plan #736). A
# FastCGI responder written here answers with the X-Foo request header it
# was given and a count of the requests it answered, and sends the headers
# X-Secret, X-Accel-Buffering and, for a URI with "accel" in it,
# X-Accel-Redirect. fastcgi_hide_header and fastcgi_pass_header change the
# headers a client gets, fastcgi_ignore_headers stops the redirect,
# fastcgi_pass_request_headers off keeps X-Foo from the responder,
# fastcgi_store keeps the answer in a file that later
# requests are served from, and fastcgi_store_access sets that file's mode.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi rewrite/)->plan(12)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_param REQUEST_URI $request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

        location /plain {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /hide {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_hide_header X-Secret;
        }

        location /pass {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_pass_header X-Accel-Buffering;
        }

        location /accel {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /accel_ignored {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_ignore_headers X-Accel-Redirect;
        }

        location /redirected {
            return 200 "redirected\n";
        }

        location /headers {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /noheaders {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_pass_request_headers off;
        }

        location /store/ {
            try_files $uri @store;
        }

        location @store {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_store on;
        }

        location /nostore/ {
            try_files $uri @nostore;
        }

        location @nostore {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /access/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_store on;
            fastcgi_store_access user:rw group:rw all:r;
        }
    }
}

EOF

my $d = $t->testdir();
mkdir("$d/$_") for qw/store nostore access/;

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

# fastcgi_hide_header and fastcgi_pass_header

like(http_get('/plain'), qr/^X-Secret: s\x0d$/m, 'not hidden');
unlike(http_get('/hide'), qr/X-Secret/, 'hide header');
unlike(http_get('/plain'), qr/X-Accel-Buffering/, 'not passed');
like(http_get('/pass'), qr/^X-Accel-Buffering: yes\x0d$/m, 'pass header');

# fastcgi_ignore_headers

like(http_get('/accel'), qr/ 200 .*\x0d\x0a\x0d\x0aredirected\n$/s,
	'X-Accel-Redirect');
like(http_get('/accel_ignored'), qr/ 200 .*\x0d\x0a\x0d\x0an:\d+ /s,
	'ignore headers');

# fastcgi_pass_request_headers

like(get_foo('/headers'), qr/ foo:bar\n$/, 'request headers');
like(get_foo('/noheaders'), qr/ foo:none\n$/, 'pass request headers off');

# fastcgi_store: the second request is served from the stored file

my $first = body(http_get('/store/file'));
is(body(http_get('/store/file')), $first, 'store');
isnt(body(http_get('/nostore/file')), body(http_get('/nostore/file')),
	'no store');

# fastcgi_store_access

http_get('/access/file');
is(sprintf('%04o', (stat("$d/store/file"))[2] & 07777), '0600',
	'store access default');
is(sprintf('%04o', (stat("$d/access/file"))[2] & 07777), '0664',
	'store access');

###############################################################################

sub body {
	my ($r) = @_;
	my ($b) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return $b // 'none';
}

sub get_foo {
	my ($uri) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
X-Foo: bar

EOF
}

###############################################################################

# Answer each request with "n:<count> foo:<X-Foo>".

sub fastcgi_daemon {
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

	my $n = 0;

	while (my $client = $server->accept()) {
		my ($id, $params) = (1, '');

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			my $rec = readn($client, $len + $pad);
			last unless defined $rec;
			$params .= substr($rec, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}

		my %p = parse_params($params);
		my $uri = $p{REQUEST_URI} // '';

		$n++;

		my $body = "n:$n foo:" . ($p{HTTP_X_FOO} // 'none') . "\n";

		my $out = "Status: 200 OK\r\nContent-Type: text/plain\r\n"
			. "X-Secret: s\r\nX-Accel-Buffering: yes\r\n"
			. ($uri =~ /accel/ ? "X-Accel-Redirect: /redirected\r\n" : '')
			. "\r\n" . $body;

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

		close $client;
	}
}

sub parse_params {
	my ($s) = @_;
	my %p;
	while (length $s) {
		my @len;
		for (1, 2) {
			my $l = unpack('C', $s);
			if ($l & 0x80) {
				$l = unpack('N', $s) & 0x7fffffff;
				$s = substr($s, 4);
			} else {
				$s = substr($s, 1);
			}
			push @len, $l;
		}
		my $name = substr($s, 0, $len[0]);
		$p{$name} = substr($s, $len[0], $len[1]);
		$s = substr($s, $len[0] + $len[1]);
	}
	return %p;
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

###############################################################################
