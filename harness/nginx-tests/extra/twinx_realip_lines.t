#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http realip/)->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            set_real_ip_from 127.0.0.1;
            set_real_ip_from 10.0.0.0/8;
            add_header X-IP $remote_addr;

            location /real { real_ip_header X-Real-IP; }
            location /own { real_ip_header X-Own; }
            location /forwarded { real_ip_header X-Forwarded-For; }
            location /lower { real_ip_header x-forwarded-for; }

            location /recursive/ {
                real_ip_recursive on;
                location /recursive/real { real_ip_header X-Real-IP; }
                location /recursive/own { real_ip_header X-Own; }
                location /recursive/forwarded { real_ip_header X-Forwarded-For; }
            }
        }
    }
}

END

$t->write_file($_, '') for qw/real own forwarded lower/;
mkdir($t->testdir() . '/recursive');
$t->write_file("recursive/$_", '') for qw/real own forwarded/;

$t->run();

my ($one, $two) = ('192.0.2.1', '192.0.2.2');

is(ip('/real', 'X-Real-IP', $one, $two), $one, 'X-Real-IP');
is(ip('/own', 'X-Own', $one, $two), $one, 'own header');
is(ip('/real', 'X-Real-IP', '', $two), '127.0.0.1', 'X-Real-IP, first empty');
is(ip('/own', 'X-Own', '', $two), '127.0.0.1', 'own header, first empty');
is(ip('/real', 'X-Real-IP', "$two, $one", $two), $one,
	'X-Real-IP, addresses in the first line');
is(ip('/own', 'X-Own', "$two, $one", $two), $one,
	'own header, addresses in the first line');
is(ip('/forwarded', 'X-Forwarded-For', $one, $two), $two, 'X-Forwarded-For');
is(ip('/lower', 'X-Forwarded-For', $one, $two), $one,
	'x-forwarded-for in lower case');

is(ip('/recursive/real', 'X-Real-IP', "$one, 10.0.0.1", $two), $one,
	'X-Real-IP, recursive');
is(ip('/recursive/own', 'X-Own', '10.0.0.2, 10.0.0.1', $two), '10.0.0.2',
	'own header, recursive, all trusted');
is(ip('/recursive/own', 'X-Own', $one, '10.0.0.1'), $one,
	'own header, recursive, trusted second line');
is(ip('/recursive/forwarded', 'X-Forwarded-For', $one, '10.0.0.1'), $one,
	'X-Forwarded-For, recursive');

sub ip {
	my ($uri, $name, @lines) = @_;
	my $headers = join '', map { "$name: $_\n" } @lines;
	my ($ip) = http("GET $uri HTTP/1.0\n$headers\n") =~ /^X-IP: (\S+)/m;
	return $ip;
}
