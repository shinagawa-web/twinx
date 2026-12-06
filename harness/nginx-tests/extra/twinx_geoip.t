#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# The http geoip module: the variables of geoip_country, geoip_city and
# geoip_org, which address geoip_proxy lets X-Forwarded-For give, and
# geoip_proxy_recursive on and off. The legacy GeoIP databases are built
# here, as nginx-tests' geoip.t builds them. The reference nginx has the
# module as a dynamic one, so the configuration loads it.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http/);

write_conf('off');

# country database:
#
# "10.0.0.1","10.0.0.1","RU","Russian Federation"
# "2001:db8::","2001:db8::","US","United States"

my $data = '';

for my $i (0 .. 156) {
	# skip to offset 32 if 1st bit set in ipv6 address wins
	$data .= pack_node($i + 1) . pack_node(32), next if $i == 2;
	# otherwise default to RU
	$data .= pack_node(0xffffb9) . pack_node(0xffff00), next if $i == 31;
	# continue checking bits set in ipv6 address
	$data .= pack_node(0xffff00) . pack_node($i + 1), next
		if grep $_ == $i, (44, 49, 50, 52, 53, 55, 56, 57);
	# last bit set in ipv6 address
	$data .= pack_node(0xffffe1) . pack_node(0xffff00), next if $i == 156;
	$data .= pack_node($i + 1) . pack_node(0xffff00);
}

$data .= chr(0x00) x 3;
$data .= chr(0xFF) x 3;
$data .= chr(12);

$t->write_file('country.dat', $data);

# city database:
#
# "167772161","167772161","RU","48","Moscow","119034","55.7543",37.6202",,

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

# organization database:
#
# "167772161","167772161","Nginx"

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
$t->try_run('no geoip module')->plan(17);

###############################################################################

my $moscow = "country=RU RUS Russian Federation\n"
	. "city=EU RU RUS Russian Federation 48 Moscow City Moscow 119034\n"
	. "point=55.7543 37.6202 0 0\n"
	. "org=Nginx\n";

# the city and org databases know only 10.0.0.1; the country database
# answers RU for every IPv4 address

my $unknown = "country=RU RUS Russian Federation\n"
	. "city=" . ' ' x 7 . "\n"
	. "point=" . ' ' x 3 . "\n"
	. "org=\n";

# geoip_country, geoip_city and geoip_org, from a trusted proxy

is(body(get('10.0.0.1')), $moscow, 'variables of the address');
like(get('10.0.0.1'), qr/^Country: RU\x0d$/m, 'country code in a header');
is(body(get('2001:db8::')), "country=US USA United States\n"
	. "city=" . ' ' x 7 . "\n" . "point=" . ' ' x 3 . "\n" . "org=\n", 'ipv6 country');
is(body(get('::ffff:10.0.0.1')), $moscow, 'ipv4-mapped ipv6 address');
is(body(get('10.0.0.2')), $unknown, 'address no database knows');
is(body(get(undef)), $unknown, 'no X-Forwarded-For');

# geoip_proxy: X-Forwarded-For only from an address it names

is(body(get('10.0.0.1', '127.0.0.2')), $unknown, 'untrusted proxy');
is(body(get('10.0.0.1', '127.0.0.3')), $moscow, 'trusted proxy network');

# geoip_proxy_recursive off: the last address of X-Forwarded-For

is(body(get('10.0.0.1, 127.0.0.1')), $unknown, 'not recursive, trusted last');
is(body(get('127.0.0.1, 10.0.0.1')), $moscow, 'not recursive, last');
is(body(get('10.0.0.1, 10.0.0.2')), $unknown, 'not recursive, two untrusted');
is(body(get('10.0.0.2', undef, 'X-Forwarded-For: 10.0.0.1')), $moscow,
	'not recursive, two headers');

$t->stop();

# geoip_proxy_recursive on: the last address no geoip_proxy names

write_conf('on');
$t->run();

is(body(get('10.0.0.1, 127.0.0.1')), $moscow, 'recursive, trusted last');
is(body(get('10.0.0.1, 127.0.0.1, 127.0.0.3')), $moscow,
	'recursive, two trusted');
is(body(get('10.0.0.1, 10.0.0.2, 127.0.0.1')), $unknown,
	'recursive, untrusted before');
is(body(get('127.0.0.1, 127.0.0.3')), $unknown, 'recursive, all trusted');
is(body(get('10.0.0.1, 127.0.0.1', '127.0.0.2')), $unknown,
	'recursive, untrusted proxy');

# the subs below hold it, so that its last checks would come too late

undef $t;

###############################################################################

sub write_conf {
	my ($recursive) = @_;

	$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

load_module /usr/lib/nginx/modules/ngx_http_geoip_module.so;

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    geoip_proxy            127.0.0.1;
    geoip_proxy            127.0.0.3/32;
    geoip_proxy_recursive  $recursive;

    geoip_country  %%TESTDIR%%/country.dat;
    geoip_city     %%TESTDIR%%/city.dat;
    geoip_org      %%TESTDIR%%/org.dat;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            add_header Country \$geoip_country_code;
            return 200 "country=\$geoip_country_code \$geoip_country_code3 \$geoip_country_name
city=\$geoip_city_continent_code \$geoip_city_country_code \$geoip_city_country_code3 \$geoip_city_country_name \$geoip_region \$geoip_region_name \$geoip_city \$geoip_postal_code
point=\$geoip_latitude \$geoip_longitude \$geoip_area_code \$geoip_dma_code
org=\$geoip_org
";
        }
    }
}

EOF
}

sub get {
	my ($xff, $from, $more) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => $from || '127.0.0.1',
		PeerAddr => '127.0.0.1:' . port(8080),
	) or die "Can't connect to nginx: $!\n";

	my $r = "GET / HTTP/1.0\nHost: localhost\n";
	$r .= "X-Forwarded-For: $xff\n" if defined $xff;
	$r .= "$more\n" if defined $more;
	return http("$r\n", socket => $s);
}

sub body {
	my ($r) = @_;
	return '' unless defined $r;
	$r =~ s/.*?\x0d\x0a\x0d\x0a//s;
	return $r;
}

sub pack_node {
	substr pack('V', shift), 0, 3;
}

sub pack_org {
	pack('V', shift);
}

###############################################################################
