#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @bad = (
	'ht!tp://second/x', 'ht_tp://second/x', 'http:/second/x',
	'http://a_b/x', 'http://sec*nd/x', 'http://sec%6fnd/x',
	'http://u@second/x', 'http://second#x', 'http://second:8x/x',
	'http://[::1/x', 'http://[::1]a/x', 'http://[a%b]/x',
);
my @good = (
	'http://second/x_!*', 'h+t-t.p2://SECOND/x', 'http://second:/x',
	'http://second:80?x', 'http://[a_b~!]/x',
);

my $t = Test::Nginx->new()->has(qw/http rewrite/)
	->plan(3 * @bad + 2 * @good + 5);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  line  '[$request] [$request_method] [$uri] [$http_host] $status $request_length';

    error_log   %%TESTDIR%%/info.log info;
    access_log  %%TESTDIR%%/access.log line;

    server {
        listen       127.0.0.1:8080;
        server_name  first;
        return 200 first;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  second [a_b~!];
        return 200 second;
    }
}

EOC

$t->run();

like(ask("GET $_ HTTP/1.1"), qr/^HTTP\/1.1 400 /, "$_") for @bad;
like(ask("GET $_ HTTP/1.1"), qr/ 200 .*second$/s, "$_") for @good;

like(http("GET http://a_b/early"), qr/ 400 /, 'before the end of the line');
like(http("GET HTTP/1.1\x0d\x0a\x0d\x0a"), qr/^HTTP\/1.1 400 /, 'version as the uri');
like(http("GET /first HTTP/1.1\x0d\x0aHost: second\x0d\x0a\x0d\x0a"
	. "GET http://a_b/piped HTTP/1.1\x0d\x0aHost: second\x0d\x0a\x0d\x0a"),
	qr/ 200 .* 400 /s, 'pipelined request');

$t->stop();

for (@bad) {
	is(logged($t, "GET $_ HTTP/1.1"), '[-] [-] [-] 400 0', "$_ in access log");
	is(said($t, "GET $_ HTTP/1.1"), 1, "$_ in error log");
}
is(said($t, "GET $_ HTTP/1.1"), 0, "$_ in error log") for @good;
is(said($t, 'GET http://a_b/early'), 1, 'part of a line in error log');
is(said($t, 'GET http://a_b/piped HTTP/1.1', 'pipelined '), 1,
	'pipelined request in error log');

sub ask {
	my ($line) = @_;
	return http("$line\x0d\x0aHost: second\x0d\x0aConnection: close\x0d\x0a\x0d\x0a");
}

sub logged {
	my ($t, $line) = @_;
	my ($found) = $t->read_file('access.log') =~ /^\[\Q$line\E\] (.*)$/m;
	return $found;
}

sub said {
	my ($t, $line, $piped) = @_;
	$piped = '' unless defined $piped;
	my $text = "client sent invalid request while reading client ${piped}request line, "
		. "client: 127.0.0.1, server: first, request: \"$line\"";
	return scalar grep { /\Q$text\E$/ } split /\n/, $t->read_file('info.log');
}
