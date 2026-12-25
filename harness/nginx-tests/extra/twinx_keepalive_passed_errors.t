#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @codes = (400, 413, 414, 500, 501);

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(5 * @codes + 2);

my $locations = join '', map { <<"END" } @codes;
        location /text$_ { return $_ "text"; }
        location /up$_ { proxy_pass http://127.0.0.1:8080/text$_; }
        location /own$_ { return $_; }
        location /page$_ { error_page $_ /ok; return $_; }
        location /icept$_ {
            proxy_intercept_errors on;
            error_page $_ /ok;
            proxy_pass http://127.0.0.1:8080/text$_;
        }
END

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations
        location /ok { return 200 "ok"; }
        location /small {
            client_max_body_size 1;
            proxy_pass http://127.0.0.1:8080/ok;
        }
    }
}

END

$t->run();

for my $code (@codes) {
	is(answers("/text$code"), "$code 200", "return $code with a text");
	is(answers("/up$code"), "$code 200", "$code of an upstream");
	is(answers("/own$code"), $code, "return $code");
	is(answers("/page$code"), $code, "error_page $code");
	is(answers("/icept$code"), $code, "error_page $code for an upstream");
}

is(answers('/small', "Content-Length: 5\r\n", 'xxxxx'), 413, 'body too large');
is(answers('/ok', "Transfer-Encoding: x\r\n"), 501, 'unknown transfer encoding');

sub answers {
	my ($uri, $headers, $body) = @_;
	my $got = http("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
		. ($headers || '') . "\r\n" . ($body || '')
		. "GET /ok HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n");
	return join ' ', $got =~ /HTTP\/1\.1 (\d+)/g;
}
