#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use Socket qw/ CRLF /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite stub_status/)->plan(14);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  close  '$request_method $uri $status $body_bytes_sent $connection_requests';
    access_log  %%TESTDIR%%/close.log  close;

    keepalive_timeout  5 9;
    lingering_timeout  5s;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return      200 text;
            add_header  X-Added yes;
        }

        location /missing {
            return  404 gone;
        }

        location /once {
            return              200 once;
            keepalive_requests  1;
        }

        location /linger {
            return           200 linger;
            lingering_close  always;
        }

        location /status {
            access_log   off;
            stub_status;
        }

        location /file {
        }
    }
}

EOC

$t->write_file('file.html', 'file');
$t->run();

my $r = asked('GET', '/');
is(ends($r), 'close|', 'text - connection');
like($r, qr/^HTTP\/1.1 200 .*X-Added: yes.*\x0d\x0a\x0d\x0atext$/s, 'text');

$r = asked('GET', '/missing');
is(ends($r), 'close|', 'error - connection');
like($r, qr/^HTTP\/1.1 404 .*\x0d\x0a\x0d\x0agone$/s, 'error');

$r = asked('GET', '/once');
is(ends($r), 'close|', 'keepalive_requests - connection');

$r = asked('GET', '/file.html');
is(ends($r), 'close|', 'file - connection');
like($r, qr/^HTTP\/1.1 200 .*Content-Length: 4\x0d.*\x0d\x0a\x0d\x0afile$/s, 'file');

$r = asked('HEAD', '/file.html');
is(ends($r), 'close|', 'head - connection');
like($r, qr/^HTTP\/1.1 200 .*Content-Length: 4\x0d.*\x0d\x0a\x0d\x0a$/s, 'head');

my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080)) or die;
$s->print('GET / HTTP/1.1' . CRLF . 'Host: localhost' . CRLF . CRLF);
$r = answer($s, qr/text$/);
is(ends($r), 'keep-alive|timeout=9', 'kept request - connection');
$s->print('GET / HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF . CRLF);
$r = answer($s);
is(ends($r), 'close|', 'last request - connection');

$s = IO::Socket::INET->new('127.0.0.1:' . port(8080)) or die;
$s->print('GET /linger HTTP/1.1' . CRLF . 'Host: localhost' . CRLF
	. 'Connection: close' . CRLF . CRLF);
$r = answer($s);
is(ends($r), 'close|', 'lingering - connection');
like(http_get('/status'), qr/^Active connections: 2 .*Writing: 2 /ms,
	'lingering - counted');
$s->close();

$t->stop();

is($t->read_file('close.log'), <<'EOL', 'log');
GET / 200 4 1
GET /missing 404 4 1
GET /once 200 4 1
GET /file.html 200 4 1
HEAD /file.html 200 0 1
GET / 200 4 1
GET / 200 4 2
GET /linger 200 6 1
EOL

###############################################################################

sub asked {
	my ($method, $uri) = @_;
	my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080)) or die;
	$s->print("$method $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF . CRLF);
	return answer($s);
}

sub answer {
	my ($s, $until) = @_;
	my ($select, $got) = (IO::Select->new($s), '');
	while ($select->can_read(3)) {
		return $got unless $s->sysread($got, 4096, length $got);
		return $got if $until && $got =~ $until;
	}
	return "$got (open)";
}

sub ends {
	my ($r) = @_;
	return 'open' if $r =~ / \(open\)$/;
	my ($connection) = $r =~ /^Connection: (.*?)\x0d$/m;
	my ($keep) = $r =~ /^Keep-Alive: (.*?)\x0d$/m;
	return ($connection // '') . '|' . ($keep // '');
}

###############################################################################
