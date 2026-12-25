#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @values = qw/strict lax none/;
my @pairs = map { my $first = $_; map { [$first, $_] } @values } @values;

my $t = Test::Nginx->new()->has(qw/http userid/)->plan(@pairs + 3);

my $locations = join "\n", map {
	"location = /$$_[0]-$$_[1] { userid_flags samesite=$$_[0] samesite=$$_[1]; }"
} @pairs;

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    userid on;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        $locations

        location = /three {
            userid_flags samesite=none samesite=strict samesite=lax;
        }
        location = /between {
            userid_flags samesite=lax secure samesite=none;
        }
        location = /lines {
            userid_flags samesite=strict;
            userid_flags samesite=lax;
        }
    }
}

END

$t->write_file("$$_[0]-$$_[1]", '') for @pairs;
$t->write_file($_, '') for qw/three between lines/;

$t->run();

is(flags("/$$_[0]-$$_[1]"), "; samesite=$$_[0]", "$$_[0] then $$_[1]")
	for @pairs;
is(flags('/three'), '; samesite=none', 'three values');
is(flags('/between'), '; secure; samesite=lax', 'secure between two values');
is(flags('/lines'), '; samesite=strict', 'two lines');

sub flags {
	my ($uri) = @_;
	return http_get($uri) =~ /^Set-Cookie: uid=[^;]*; path=\/(.*?)\r?$/m
		? $1 : 'no cookie';
}
