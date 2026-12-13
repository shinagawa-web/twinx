#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http geo realip rewrite stream stream_geo/)
	->plan(17);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    geo $any6 {
        proxy        ::/0;
        10.0.0.0/8   ten;
        default      d;
    }

    geo $mapped {
        proxy        ::ffff:127.0.0.0/104;
        10.0.0.0/8   ten;
        default      d;
    }

    geo $four {
        proxy        127.0.0.0/8;
        10.0.0.0/8   ten;
        127.0.0.0/8  lo;
        default      d;
    }

    geo $arg_ip $source {
        proxy            0.0.0.0/0;
        127.0.0.0/8      lo;
        10.0.0.0/8       ten;
        255.255.255.255  none;
        default          d;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /geo {
            return 200 "$any6 $mapped $four $source";
        }

    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        set_real_ip_from  ::/0;
        real_ip_header    X-Forwarded-For;

        location / {
            return 200 $remote_addr;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        set_real_ip_from  127.0.0.0/8;
        real_ip_header    X-Forwarded-For;

        location / {
            return 200 $remote_addr;
        }
    }
}

END

$t->run();

like(xff('/geo?ip=127.0.0.5', '10.1.1.1'), qr/\r\n\r\nd d ten ten$/,
	'geo proxies of the other family are not trusted');
like(xff('/geo?ip=127.0.0.5', '255.255.255.255'), qr/\r\n\r\nd d lo lo$/,
	'geo forwarded 255.255.255.255 keeps the proxy address');
like(xff('/geo?ip=255.255.255.255', '10.1.1.1'), qr/\r\n\r\nd d ten none$/,
	'geo source 255.255.255.255 is not forwarded');
like(xff('/', '10.1.1.1', 8081), qr/\r\n\r\n127\.0\.0\.1$/,
	'realip IPv6 network does not trust an IPv4 client');
like(xff('/', '10.1.1.1', 8082), qr/\r\n\r\n10\.1\.1\.1$/,
	'realip IPv4 network trusts an IPv4 client');
like(xff('/', '255.255.255.255', 8082), qr/\r\n\r\n127\.0\.0\.1$/,
	'realip forwarded 255.255.255.255 keeps the client address');

my $f = $t->testdir() . '/test.conf';

like(tested($t, "pid test.pid;\nevents { }\nstream {\n    geo \$g {\n"
	. "        volatile;\n        default d;\n    }\n}\n"),
	qr/test is successful/, 'stream geo volatile');
like(tested($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        proxy 10.0.0.0/8;\n        volatile;\n        ranges;\n"
	. "        default d;\n        10.0.0.1-10.0.0.5 a;\n    }\n}\n"),
	qr/test is successful/, 'ranges after proxy and volatile');
like(tested($t, "pid test.pid;\nevents { }\nhttp {\n"
	. "    set_real_ip_from 255.255.255.255;\n}\n"),
	qr/test is successful/, 'set_real_ip_from 255.255.255.255');

is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        10.0.0.0/8 a;\n        ranges;\n    }\n}\n"),
	"the \"ranges\" directive must be the first directive inside \"geo\" "
	. "block in $f:6", 'ranges after a network');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        default d;\n        ranges;\n    }\n}\n"),
	"the \"ranges\" directive must be the first directive inside \"geo\" "
	. "block in $f:6", 'ranges after default');
is(refused($t, "pid test.pid;\nevents { }\nstream {\n    geo \$g {\n"
	. "        delete 10.0.0.0/8;\n        ranges;\n    }\n}\n"),
	"the \"ranges\" directive must be the first directive inside \"geo\" "
	. "block in $f:6", 'stream ranges after delete');
is(refused($t, "pid test.pid;\nevents { }\nstream {\n    geo \$g {\n"
	. "        proxy_recursive;\n    }\n}\n"),
	"invalid number of the geo parameters in $f:5",
	'stream geo proxy_recursive');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        255.255.255.255/32 a;\n    }\n}\n"),
	"invalid network \"255.255.255.255/32\" in $f:5",
	'geo masked broadcast network');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        delete 255.255.255.255/24;\n    }\n}\n"),
	"invalid network \"255.255.255.255/24\" in $f:5",
	'geo delete masked broadcast');
is(refused($t, "pid test.pid;\nevents { }\nhttp {\n    geo \$g {\n"
	. "        proxy 255.255.255.255/32;\n    }\n}\n"),
	"invalid network \"255.255.255.255/32\" in $f:5",
	'geo proxy masked broadcast');
is(refused($t, "pid test.pid;\nevents { }\nstream {\n    geo \$g {\n"
	. "        255.255.255.255/32 a;\n    }\n}\n"),
	"invalid network \"255.255.255.255/32\" in $f:5",
	'stream geo masked broadcast network');

sub xff {
	my ($uri, $addr, $port) = @_;
	return http(<<EOF, PeerAddr => '127.0.0.1:' . port($port || 8080));
GET $uri HTTP/1.0
Host: localhost
X-Forwarded-For: $addr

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
