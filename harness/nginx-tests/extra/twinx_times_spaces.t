#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy/);

my @taken = ('60 ', ' 60', '6 0', '1m ', '1m 30 ');
my @refused = ('1 m', ' 1m', '60 s', ' 60 ', ' ', '1s1m');

$t->plan(2 * (@taken + @refused));

for my $directive ('send_timeout', 'keepalive_timeout 60') {
	is(refused($t, $directive, $_), 0, "$directive \"$_\" taken") for @taken;
	is(refused($t, $directive, $_), 1, "$directive \"$_\" refused") for @refused;
}

sub refused {
	my ($t, $directive, $time) = @_;
	my $d = $t->testdir();

	$t->write_file('nginx.conf', <<"END");
daemon off;
pid $d/nginx.pid;

events {
}

http {
    client_body_temp_path $d/body;
    proxy_temp_path $d/proxy;
    fastcgi_temp_path $d/fastcgi;
    uwsgi_temp_path $d/uwsgi;
    scgi_temp_path $d/scgi;

    server {
        listen 127.0.0.1:8080;
        $directive "$time";
    }
}
END

	my $out = `$Test::Nginx::NGINX -t -p $d/ -c nginx.conf -e $d/error.log 2>&1`;
	return $? && $out =~ /invalid value/ ? 1 : $? ? $out : 0;
}
