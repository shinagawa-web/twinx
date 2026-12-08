#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return stream_realip/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

load_module /usr/lib/nginx/modules/ngx_stream_geoip_module.so;

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    geoip_country  %%TESTDIR%%/country.dat;
    geoip_city     %%TESTDIR%%/city.dat;
    geoip_org      %%TESTDIR%%/org.dat;

    server {
        listen           127.0.0.1:8080 proxy_protocol;
        set_real_ip_from 127.0.0.1;
        return           "country=$geoip_country_code $geoip_country_code3 $geoip_country_name
city=$geoip_city_continent_code $geoip_city_country_code $geoip_city_country_code3 $geoip_city_country_name $geoip_region $geoip_region_name $geoip_city $geoip_postal_code
point=$geoip_latitude $geoip_longitude $geoip_area_code $geoip_dma_code
org=$geoip_org
";
    }

    server {
        listen           127.0.0.1:8081 proxy_protocol;
        return           "country=$geoip_country_code org=$geoip_org city=$geoip_city";
    }

    server {
        listen           127.0.0.1:8082;
        return           "country=$geoip_country_code org=$geoip_org city=$geoip_city";
    }
}

EOF

my $data = '';

for my $i (0 .. 156) {
	$data .= pack_node($i + 1) . pack_node(32), next if $i == 2;
	$data .= pack_node(0xffffb9) . pack_node(0xffff00), next if $i == 31;
	$data .= pack_node(0xffff00) . pack_node($i + 1), next
		if grep $_ == $i, (44, 49, 50, 52, 53, 55, 56, 57);
	$data .= pack_node(0xffffe1) . pack_node(0xffff00), next if $i == 156;
	$data .= pack_node($i + 1) . pack_node(0xffff00);
}

$data .= chr(0x00) x 3;
$data .= chr(0xFF) x 3;
$data .= chr(12);

$t->write_file('country.dat', $data);

$data = '';

for my $i (0 .. 31) {
	$data .= pack_node(32) . pack_node($i + 1), next if $i == 4 or $i == 6;
	$data .= pack_node(32) . pack_node($i + 2), next if $i == 31;
	$data .= pack_node($i + 1) . pack_node(32);
}

$data .= chr(42);
$data .= chr(185);
$data .= pack('Z*', 48);
$data .= pack('Z*', 'Moscow');
$data .= pack('Z*', 119034);
$data .= pack_node(int((55.7543 + 180) * 10000));
$data .= pack_node(int((37.6202 + 180) * 10000));
$data .= chr(0) x 3;
$data .= chr(0xFF) x 3;
$data .= chr(2);
$data .= pack_node(32);

$t->write_file('city.dat', $data);

$data = '';

for my $i (0 .. 31) {
	$data .= pack_org(32) . pack_org($i + 1), next if $i == 4 or $i == 6;
	$data .= pack_org(32) . pack_org($i + 2), next if $i == 31;
	$data .= pack_org($i + 1) . pack_org(32);
}

$data .= chr(42);
$data .= pack('Z*', 'Nginx');
$data .= chr(0xFF) x 3;
$data .= chr(5);
$data .= pack_node(32);

$t->write_file('org.dat', $data);
$t->try_run('no geoip module')->plan(8);

my $moscow = "country=RU RUS Russian Federation\n"
	. "city=EU RU RUS Russian Federation 48 Moscow City Moscow 119034\n"
	. "point=55.7543 37.6202 0 0\n"
	. "org=Nginx\n";

my $unknown = "country=RU RUS Russian Federation\n"
	. "city=" . ' ' x 7 . "\n"
	. "point=" . ' ' x 3 . "\n"
	. "org=\n";

is(pp(8080, 'TCP4 10.0.0.1 127.0.0.1'), $moscow, 'variables of the address');
is(pp(8080, 'TCP6 2001:db8:: ::1'), "country=US USA United States\n"
	. "city=" . ' ' x 7 . "\n" . "point=" . ' ' x 3 . "\n" . "org=\n",
	'ipv6 country');
is(pp(8080, 'TCP6 ::ffff:10.0.0.1 ::1'), $moscow, 'ipv4-mapped ipv6 address');
is(pp(8080, 'TCP4 10.0.0.2 127.0.0.1'), $unknown, 'address no database knows');
is(pp(8080, 'UNKNOWN'), $unknown, 'proxy protocol without an address');

is(pp(8081, 'TCP4 10.0.0.1 127.0.0.1'), 'country=RU org= city=',
	'untrusted proxy');
is(pp(8081, 'TCP4 10.0.0.2 127.0.0.1'), 'country=RU org= city=',
	'untrusted proxy, address no database knows');
is(stream('127.0.0.1:' . port(8082))->read(), 'country=RU org= city=',
	'no proxy protocol');

undef $t;

sub pp {
	my ($port, $header) = @_;
	$header .= ' 1234 5678' if $header =~ /^TCP/;
	return stream('127.0.0.1:' . port($port))->io("PROXY $header\r\n");
}

sub pack_node {
	substr pack('V', shift), 0, 3;
}

sub pack_org {
	pack('V', shift);
}
