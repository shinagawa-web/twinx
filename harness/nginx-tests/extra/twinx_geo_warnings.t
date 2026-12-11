#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http geo stream stream_geo stream_return/)
	->plan(3);

my $d = $t->testdir();

$t->write_file_expand('geo.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    geo $geo_nets {
        default         na;
        default         nb;
        10.0.0.0/8      nx;
        10.0.0.0/16     ny;
        10.0.0.0/8      nz;
        10.1.2.3/16     nw;
        delete          192.168.0.0/16;
        ::1/128         n6;
        ::1             n7;
        delete          10.0.0.1/16;
        proxy           10.0.0.1/8;
    }

    geo $geo_ranges {
        ranges;
        default                  ra;
        default                  rb;
        10.0.0.0-10.0.255.255    rx;
        10.0.0.0-10.0.255.255    ry;
        10.1.0.0-10.2.255.255    rz;
        10.1.0.0-10.2.255.255    rq;
        delete                   10.3.0.0-10.3.0.255;
        delete                   10.0.0.0-10.0.0.255;
        10.0.0.0-10.0.0.255      rr;
    }

    server {
        listen        127.0.0.1:8080;
        server_name   localhost;
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    geo $stream_nets {
        0.0.0.0/0       sx;
        default         sd;
        delete          172.16.0.1/12;
        2001:db8::/32   ss;
        2001:db8::/32   st;
    }

    geo $stream_ranges {
        ranges;
        default                     ta;
        default                     tb;
        192.168.0.0-192.168.0.255   tx;
        192.168.0.0-192.168.0.255   ty;
        delete                      192.168.1.0-192.168.1.255;
    }

    server {
        listen        127.0.0.1:8081;
        return        x;
    }
}

END

my @warnings = (
	['duplicate network "default", value: "nb", old value: "na"', 'nb'],
	['duplicate network "default", value: "nb", old value: "na"', 'nb'],
	['duplicate network "10.0.0.0/8", value: "nz", old value: "ny"', 'nz'],
	['low address bits of 10.1.2.3/16 are meaningless', 'nw'],
	['no network "192.168.0.0/16" to delete', '192.168.0.0/16'],
	['duplicate network "::1", value: "n7", old value: "n6"', 'n7'],
	['low address bits of 10.0.0.1/16 are meaningless', '10.0.0.1/16'],
	['low address bits of 10.0.0.1/8 are meaningless', '10.0.0.1/8'],
	['duplicate default geo range value: "rb", old value: "ra"', 'rb'],
	['duplicate range "10.0.0.0-10.0.255.255", value: "ry", old value: "rx"',
		'ry'],
	['duplicate range "10.1.0.0-10.2.255.255", value: "rq", old value: "rz"',
		'rq'],
	['duplicate range "10.1.0.0-10.2.255.255", value: "rq", old value: "rz"',
		'rq'],
	['no address range "10.3.0.0-10.3.0.255" to delete',
		'10.3.0.0-10.3.0.255'],
	['no address range "10.0.0.0-10.0.0.255" to delete',
		'10.0.0.0-10.0.0.255'],
	['duplicate network "default", value: "sd", old value: "sx"', 'sd'],
	['low address bits of 172.16.0.1/12 are meaningless', '172.16.0.1/12'],
	['no network "172.16.0.1/12" to delete', '172.16.0.1/12'],
	['duplicate network "2001:db8::/32", value: "st", old value: "ss"', 'st'],
	['duplicate default geo range value: "tb", old value: "ta"', 'tb'],
	['duplicate range "192.168.0.0-192.168.0.255", value: "ty", '
		. 'old value: "tx"', 'ty'],
	['no address range "192.168.1.0-192.168.1.255" to delete',
		'192.168.1.0-192.168.1.255'],
);

my @lines = split /\n/, $t->read_file('geo.conf');

my @expected = map {
	my ($text, $key) = @$_;
	my ($n) = grep { $lines[$_ - 1] =~ /\s\Q$key\E;$/ } 1 .. @lines;
	"$text:" . ($n // 0);
} @warnings;

my $code = system("$Test::Nginx::NGINX -p $d/ -c geo.conf -e geo.log -t "
	. ">$d/geo.out 2>&1");
my $out = $t->read_file('geo.out');

is($code, 0, 'geo warnings, accepted');

my @found;
while ($out =~ /\[warn\] (?:\d+#\d+: )?((?:duplicate|no network|no address range|low address bits) .*) in \S*geo\.conf:(\d+)$/gm) {
	push @found, "$1:$2";
}

is(scalar(grep { /:0$/ } @expected), 0, 'geo warnings, directives found');
is(join("\n", @found), join("\n", @expected),
	'geo warnings, in order at their lines');
