#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http limit_conn limit_req stream/)
	->has(qw/geo map split_clients stream_geo stream_map/)
	->has(qw/stream_split_clients http_ssl proxy/);
my $f = $t->testdir() . '/test.conf';

$t->write_file('error.log', '');

my $upstream = "    upstream u {\n        zone u 1m;\n"
	. "        server backend.example.com:8081 resolve;\n    }\n";

my @cases;
for (
	['http', 'limit_conn_zone', ''],
	['http', 'limit_conn_zone', ' $remote_addr'],
	['http', 'limit_req_zone', ''],
	['http', 'limit_req_zone', ' $remote_addr'],
	['http', 'limit_req_zone', ' $remote_addr zone=a:1m'],
	['stream', 'limit_conn_zone', ''],
	['stream', 'limit_conn_zone', ' $remote_addr'],
) {
	my ($block, $name, $args) = @$_;
	push @cases, ["\"$name$args\" in $block",
		"events { }\n$block {\n    $name$args;\n}\n", $name, 3];
}
for my $block (qw/ http stream /) {
	push @cases, ["\"$_->[0]$_->[1]\" in $block",
		"events { }\n$block {\n    $_->[0]$_->[1] {\n        $_->[2];\n"
		. "    }\n}\n", $_->[0], 3]
		for ['geo', '', 'default 0'],
			['map', '', 'default 0'],
			['map', ' $remote_addr', 'default 0'],
			['split_clients', '', '* a'],
			['split_clients', ' $remote_addr', '* a'],
			['upstream', '', 'server 127.0.0.1:8081'];
	push @cases, ["\"$_\" without arguments before an upstream in $block",
		"events { }\n$block {\n"
		. ($_ eq 'resolver' ? '' : "    resolver 127.0.0.1:8080;\n")
		. "    $_;\n$upstream}\n", $_, $_ eq 'resolver' ? 3 : 4]
		for qw/ resolver resolver_timeout /;
}

for (
	['http', 'geoip_country'], ['http', 'geoip_city'],
	['http', 'geoip_org'], ['http', 'geoip_proxy'],
	['stream', 'geoip_country'], ['stream', 'geoip_city'],
	['stream', 'geoip_org'],
) {
	my ($block, $name) = @$_;
	push @cases, ["\"$name\" in $block",
		"load_module /usr/lib/nginx/modules/ngx_${block}_geoip_module.so; "
		. "events { }\n$block {\n    $name;\n}\n", $name, 3];
}

push @cases, ['"ssl_object_cache_inheritable" in main',
	"ssl_object_cache_inheritable;\nevents { }\n",
	'ssl_object_cache_inheritable', 1];

$t->plan(@cases + 2);

is(refused($t, $_->[1]), "invalid number of arguments in \"$_->[2]\" "
	. "directive in $f:$_->[3]", $_->[0]) for @cases;

$t->write_file_expand('named.conf', <<'EOF');

%%TEST_GLOBALS%%

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream あああ {
        server 127.0.0.1:8081;
    }

    server {
        listen 127.0.0.1:8080;

        location /a/ {
            proxy_pass http://あああ;
        }
    }
}

EOF

my $d = $t->testdir();
like(`$Test::Nginx::NGINX -p $d/ -c named.conf -e test.log -t 2>&1`,
	qr/test is successful/,
	'proxy_pass to a group whose name is not ASCII');

is(refused($t, "events { }\nhttp {\n    server {\n        location /a/ {\n"
	. "            proxy_pass http://あああ;\n        }\n    }\n}\n"),
	"host not found in upstream \"あああ\" in $f:5",
	'proxy_pass to an unknown name that is not ASCII');

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
