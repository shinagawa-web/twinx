#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite/)->plan(3);

$t->write_file_expand('nginx.conf', conf('', 'one'));
$t->run();

like(http_get('/'), qr/one$/, 'before a reload');

my $deep = 'location / { ' x 1000 . '} ' x 1000;
$t->write_file_expand('nginx.conf', conf($deep, 'one'));
kill 'HUP', $t->read_file('nginx.pid');

select undef, undef, undef, 2;

like(http_get('/'), qr/one$/, 'after a reload to 1000 nested locations');

$t->write_file_expand('nginx.conf', conf('', 'two'));
kill 'HUP', $t->read_file('nginx.pid');

like(answer($t, qr/two$/), qr/two$/, 'the next good reload');

sub conf {
	my ($extra, $text) = @_;
	return <<"EOF";

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        return 200 $text;

        $extra
    }
}

EOF
}

sub answer {
	my ($t, $want) = @_;
	my $r;
	for (1 .. 50) {
		$r = http_get('/');
		last if $r =~ $want;
		select undef, undef, undef, 0.1;
	}
	return $r;
}
