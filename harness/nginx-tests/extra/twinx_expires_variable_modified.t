#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http map/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    map $arg_v $v {
        default  off;
        hour     1h;
        mod      "modified 1h";
        plus     "modified +1h";
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /variable { expires $v; }
        location /both { expires modified $v; }
        location /literal { expires modified 1h; }
    }
}

EOC

old_file($t, $_) for qw/variable both literal/;
$t->run();

is(seen('/variable?v=mod'), '|', 'modified 1h in a variable');
is(seen('/variable?v=plus'), '|', 'modified +1h in a variable');
is(seen('/variable?v=hour'), 'set|max-age=3600', '1h in a variable');
is(seen('/both?v=hour'), 'set|no-cache', 'modified and a variable');
is(seen('/both?v=mod'), '|', 'modified twice');
is(seen('/literal'), 'set|no-cache', 'modified 1h');

sub old_file {
	my ($t, $name) = @_;
	$t->write_file($name, 'x');
	my $time = time() - 172800;
	utime($time, $time, $t->testdir() . "/$name");
}

sub seen {
	my ($uri) = @_;
	my $r = http_get($uri);
	return join '|', $r =~ /^Expires: /m ? 'set' : '',
		$r =~ /^Cache-Control: (.*?)\r$/m ? $1 : '';
}
