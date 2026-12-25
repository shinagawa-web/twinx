#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @closed = (400, 413, 414, 495, 496, 497, 500, 501);
my @kept = (404, 503);

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)
	->plan(5 * (@closed + @kept));

my $locations = join '', map { <<"END" } @closed, @kept;
        location /text$_ { return $_ "text"; }
        location /status$_ { error_page $_ =200 /ok; return $_; }
        location /named$_ { error_page $_ = \@named; return $_; }
        location /url$_ { error_page $_ http://localhost/; return $_; }
        location /icept$_ {
            proxy_intercept_errors on;
            error_page $_ =200 /ok;
            proxy_pass http://127.0.0.1:8080/text$_;
        }
        location /again$_ {
            recursive_error_pages on;
            error_page $_ =403 /denied;
            return $_;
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
        location \@named { return 200 "named"; }
        location /denied {
            recursive_error_pages on;
            error_page 403 =200 /ok;
            return 403;
        }
    }
}

END

$t->run();

for my $code (@closed, @kept) {
	my $next = (grep { $_ == $code } @closed) ? '' : ' 200';
	is(answers("/status$code"), "200$next", "error_page $code =200");
	is(answers("/named$code"), "200$next", "error_page $code = named");
	is(answers("/url$code"), "302$next", "error_page $code url");
	is(answers("/icept$code"), "200$next", "error_page $code intercepted");
	is(answers("/again$code"), "200$next", "error_page $code recursive");
}

sub answers {
	my ($uri) = @_;
	my $got = http("GET $uri HTTP/1.1\r\nHost: localhost\r\n\r\n"
		. "GET /ok HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n");
	return join ' ', $got =~ /HTTP\/1\.1 (\d+)/g;
}
