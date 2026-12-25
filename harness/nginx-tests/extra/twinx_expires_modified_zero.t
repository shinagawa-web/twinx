#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /zero { expires modified 0; }
        location /plus { expires modified +0s; }
        location /variable { expires modified $arg_e; }
        location /hour { expires modified 1h; }
        location /negative { expires modified -1; }
    }
}

EOC

old_file($t, $_) for qw/zero plus variable hour negative/;
$t->run();

is(seen('/zero'), 'max-age=0 now', 'modified 0');
is(seen('/plus'), 'max-age=0 now', 'modified +0s');
is(seen('/variable?e=0'), 'max-age=0 now', 'variable with 0');
is(seen('/variable?e=1h'), 'no-cache past', 'variable with 1h');
is(seen('/hour'), 'no-cache past', 'modified 1h');
is(seen('/negative'), 'no-cache past', 'modified -1');

sub old_file {
	my ($t, $name) = @_;
	$t->write_file($name, 'x');
	my $time = time() - 172800;
	utime($time, $time, $t->testdir() . "/$name");
}

sub seen {
	my ($uri) = @_;
	my $r = http_get($uri);
	my ($date, $expires, $cc) = map { $r =~ /^$_: (.*?)\r$/m ? $1 : '' }
		qw/Date Expires Cache-Control/;
	return "$cc " . ($expires eq $date ? 'now' : 'past');
}
