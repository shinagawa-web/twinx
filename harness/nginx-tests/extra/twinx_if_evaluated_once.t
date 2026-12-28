#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite map/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $arg_v $m {
        volatile;
        default          0;
        "~^(a+)+\1$"     1;
        yes              1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;
        error_log    %%TESTDIR%%/location.log;

        location / {
            if ($m) { return 200 "matched"; }
            return 200 "after";
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  other;
        error_log    %%TESTDIR%%/server.log;

        if ($m) { return 200 "matched"; }
        return 200 "after";
    }
}

EOF

$t->run()->plan(6);

my $bad = 'a' x 60 . '!';

like(get(8080, 'yes'), qr/matched$/, 'location, matched');
like(get(8080, $bad), qr/after$/, 'location, limit');
like(get(8081, 'yes'), qr/matched$/, 'server, matched');
like(get(8081, $bad), qr/after$/, 'server, limit');

$t->stop();

is(alerts($t, 'location.log'), 1, 'location, one alert');
is(alerts($t, 'server.log'), 1, 'server, one alert');

sub get {
	my ($port, $value) = @_;
	my $r = http_get("/?v=$value", socket => IO::Socket::INET->new(
		PeerAddr => '127.0.0.1:' . port($port)));
	return defined $r ? $r : '';
}

sub alerts {
	my ($t, $file) = @_;
	my $n = () = $t->read_file($file) =~ /\[alert\].* pcre2?_\w+\(\) failed/g;
	return $n;
}
