#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http realip access stream stream_access stream_realip/)
	->has(qw/stream_return mail smtp/)->plan(3);

my $d = $t->testdir();

$t->write_file_expand('low.conf', <<'END');

%%TEST_GLOBALS%%

load_module /usr/lib/nginx/modules/ngx_http_geoip_module.so;

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    geoip_proxy       10.0.0.1/8;
    geoip_proxy       10.0.0.0/8;
    geoip_proxy       255.255.255.255;
    set_real_ip_from  192.168.1.1/24;
    set_real_ip_from  192.168.0.0/16;

    server {
        listen        127.0.0.1:8080;
        allow         10.1.2.3/16;
        deny          2001:db8::1/32;
        allow         127.0.0.1;
        deny          all;

        location / {
            allow     unix:;
            deny      ::/0;
            set_real_ip_from 10.9.9.9/32;
        }
    }
}

mail {
    auth_http         127.0.0.1:8081;
    set_real_ip_from  172.16.0.1/12;

    server {
        listen        127.0.0.1:8025;
        protocol      smtp;
        set_real_ip_from ::1/64;
        set_real_ip_from ::1;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    set_real_ip_from  10.20.0.1/16;

    server {
        listen        127.0.0.1:8082;
        allow         192.168.2.1/24;
        deny          0.0.0.0/0;
        return        x;
    }
}

END

my @meaningless = ('10.0.0.1/8', '192.168.1.1/24', '10.1.2.3/16',
	'2001:db8::1/32', '172.16.0.1/12', '::1/64', '10.20.0.1/16',
	'192.168.2.1/24');

my $n = 0;
my @expected = map {
	$n++;
	my $line = $_;
	map { $line =~ /\s\Q$_\E;$/ ? "$_:$n" : () } @meaningless
} split /\n/, $t->read_file('low.conf');

my $code = system("$Test::Nginx::NGINX -p $d/ -c low.conf -e low.log -t "
	. ">$d/low.out 2>&1");
my $out = $t->read_file('low.out');

is($code, 0, 'low address bits, accepted');

my @found;
while ($out =~ /\[warn\] (?:\d+#\d+: )?low address bits of (\S+) are meaningless in \S*low\.conf:(\d+)$/gm) {
	push @found, "$1:$2";
}

is(scalar @expected, 8, 'low address bits, directives found');
is(join(' ', @found), join(' ', @expected),
	'low address bits, warnings in order at their lines');

