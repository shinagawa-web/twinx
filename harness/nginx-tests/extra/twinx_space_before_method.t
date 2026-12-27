#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(17);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  line  '[$request] [$request_method] [$uri] $status $request_length';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        error_log   %%TESTDIR%%/info.log info;
        access_log  %%TESTDIR%%/access.log line;

        location / {
            return 200 ok;
        }
    }
}

EOC

$t->run();

like(ask(' GET /space HTTP/1.1'), qr/ 400 /, 'space');
like(ask('  GET /spaces HTTP/1.1'), qr/ 400 /, 'two spaces');
like(ask("\tGET /tab HTTP/1.1"), qr/ 400 /, 'tab');
like(ask("\x0d\x0a GET /after HTTP/1.1"), qr/ 400 /, 'space after an empty line');
like(ask("\x0d\x0a\x0aGET /empty HTTP/1.1"), qr/ 200 /, 'empty lines');

like(ask(' GET /long' . 'a' x 9000 . ' HTTP/1.1'), qr/ 400 /, 'space before a long line');
like(ask(' GET /old'), qr/ 400 /, 'space and no version');
like(http("GET /first HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a"
	. " GET /second HTTP/1.1\x0d\x0aHost: localhost\x0d\x0a\x0d\x0a"), qr/ 200 .* 400 /s, 'space in a pipelined request');

$t->stop();

is(logged($t, 'space'), "[ GET /space HTTP/1.1] [-] [-] 400 0", 'space in access log');
is(logged($t, 'tab'), '[\x09GET /tab HTTP/1.1] [-] [-] 400 0', 'tab in access log');
like(logged($t, 'empty'), qr!^\[GET /empty HTTP/1.1\] \[GET\] \[/empty\] 200 !, 'empty lines in access log');
is(said($t, ' GET /space HTTP/1.1'), 1, 'space in error log');
is(said($t, "\tGET /tab HTTP/1.1"), 1, 'tab in error log');
is(said($t, 'GET /empty HTTP/1.1'), 0, 'empty lines in error log');
is(said($t, ' GET /second HTTP/1.1', 'pipelined '), 1, 'pipelined request in error log');
is(said($t, ' GET /second HTTP/1.1'), 0, 'pipelined request only as such');
is(logged($t, 'second'), '[ GET /second HTTP/1.1] [-] [-] 400 0', 'pipelined request in access log');

sub ask {
	my ($line) = @_;
	return http("$line\x0d\x0aHost: localhost\x0d\x0aConnection: close\x0d\x0a\x0d\x0a");
}

sub logged {
	my ($t, $name) = @_;
	my ($line) = grep { m!/$name ! } split /\n/, $t->read_file('access.log');
	return $line;
}

sub said {
	my ($t, $line, $piped) = @_;
	$piped = '' unless defined $piped;
	my $text = "client sent invalid method while reading client ${piped}request line, "
		. "client: 127.0.0.1, server: localhost, request: \"$line\"";
	return scalar grep { /\Q$text\E$/ } split /\n/, $t->read_file('info.log');
}
