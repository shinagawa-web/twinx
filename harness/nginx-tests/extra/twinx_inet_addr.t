#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http geo realip access rewrite/)->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    geo $arg_a $ranges {
        ranges;
        default                no;
        010.0.0.1-10.0.0.5     zeros;
        1..2.3-1.0.2.5         dots;
    }

    geo $arg_a $nets {
        default                no;
        192.168.01.0/24        zeros;
        172.16.0.0/012         prefix;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set_real_ip_from  127.000.000.001;
        real_ip_header    X-Real-IP;

        location /geo {
            return 200 "$ranges $nets";
        }

        location /addr {
            return 200 $remote_addr;
        }

        location /access {
            root    %%TESTDIR%%;
            allow   192.168.010.0/24;
            deny    all;
        }
    }
}

END

$t->write_file('access', 'allowed');
$t->run();

like(http_get('/geo?a=010.0.0.3'), qr/\r\n\r\nzeros no$/, 'geo range with leading zeros');
like(http_get('/geo?a=1..2.4'), qr/\r\n\r\ndots no$/, 'geo range with an empty part');
like(http_get('/geo?a=192.168.1.9'), qr/\r\n\r\nno zeros$/, 'geo network with leading zeros');
like(http_get('/geo?a=172.31.0.1'), qr/\r\n\r\nno prefix$/, 'geo prefix length with a leading zero');
like(real('/addr', '192.168.010.1'), qr/\r\n\r\n192\.168\.10\.1$/, 'real address with leading zeros is decimal');
like(real('/access', '192.168.10.7'), qr/ 200 .*allowed$/s, 'allow with leading zeros');
like(real('/access', '192.168.8.7'), qr/ 403 /, 'allow with leading zeros is not octal');

my $f = $t->testdir() . '/test.conf';

like(tested($t, "load_module /usr/lib/nginx/modules/ngx_http_geoip_module.so;\n"
	. "pid test.pid;\nevents { }\nhttp {\n    geoip_proxy 010.0.0.1;\n"
	. "    set_real_ip_from 10.0.0.0/08;\n    allow 192.168.01.1;\n}\n"),
	qr/test is successful/, 'leading zeros accepted');

is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    allow 10.0.0.1/+8;\n}\n"),
	"invalid parameter \"10.0.0.1/+8\" in $f:4", 'prefix length with plus');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        10.0.0.0/+8 a;\n    }\n}\n"),
	"invalid network \"10.0.0.0/+8\" in $f:5", 'geo prefix length with plus');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    deny 255.255.255.255;\n}\n"),
	"invalid parameter \"255.255.255.255\" in $f:4", 'broadcast address');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    allow 10.0.0.256;\n}\n"),
	"invalid parameter \"10.0.0.256\" in $f:4", 'part over 255');

sub real {
	my ($uri, $addr) = @_;
	return http(<<EOF);
GET $uri HTTP/1.0
Host: localhost
X-Real-IP: $addr

EOF
}

sub tested {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', $conf);
	return `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
}

sub refused {
	my ($t, $conf) = @_;
	my $err = tested($t, $conf);
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
