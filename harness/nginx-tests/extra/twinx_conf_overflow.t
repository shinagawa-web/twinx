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

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy upstream_hash upstream_zone stream/)
	->has(qw/stream_upstream_hash stream_upstream_zone/);
my $f = $t->testdir() . '/test.conf';

$t->write_file('error.log', '');

my $big = '9223372036854775808';
my @cases = (
	"ssl_session_timeout 213503982334602d",
	"ssl_session_timeout 9223372036854775807s1",
	"open_file_cache_valid 213503982334602d",
	"proxy_temp_path temp $big $big",
	"client_body_temp_path temp $big $big",
	"proxy_temp_path temp 11",
);

my $max = '9223372036854775807';
my @resolvers = ("valid=${big}s", "valid=213503982334602d", "valid=${max}s1");

my %weights = (
	100000000000000 => '256000000000000008',
	$max => '18446744073709549064',
);

$t->plan(@cases + @resolvers + 1 + 2 * keys(%weights) + 2);

for my $case (@cases) {
	my ($name) = split ' ', $case;
	is(refused($t, "events { }\nhttp {\n    $case;\n}\n"),
		"\"$name\" directive invalid value in $f:3", $case);
}

for my $valid (@resolvers) {
	is(refused($t, "events { }\nhttp {\n    resolver 127.0.0.1 $valid;\n}\n"),
		"invalid parameter: $valid in $f:3", "resolver $valid");
}

like(tested($t, in_http("resolver 127.0.0.1 valid=${max}s;")),
	qr/test is successful/, "resolver valid=${max}s");

for my $weight (sort keys %weights) {
	for my $block ('http', 'stream') {
		is(refused($t, "events { }\n$block {\n" . upstream('', $weight) . "}\n"),
			"malloc($weights{$weight}) failed (12: Cannot allocate memory)",
			"$block consistent hash weight=$weight");
	}
}

my $zoned = upstream('zone %s 64k;', 100000000000000);

$t->write_file_expand('nginx.conf', <<'EOF' . "stream {\n" . sprintf($zoned, 's') . <<'EOF' . sprintf($zoned, 'h') . <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

EOF

    log_format  status  $status;

    server {
        listen      127.0.0.1:8081;
        proxy_pass  u;
        access_log  %%TESTDIR%%/status.log status;
    }
}

http {
    %%TEST_GLOBALS_HTTP%%

EOF

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://u;
        }
    }
}

EOF

$t->run();

like(http_get('/'), qr/^HTTP\S+ 500 /, 'http zone with too many points');

stream('127.0.0.1:' . port(8081))->read();
$t->stop();

is($t->read_file('status.log'), "500\n", 'stream zone with too many points');

sub upstream {
	my ($zone, $weight) = @_;
	return "    upstream u {\n        $zone\n"
		. "        hash \$remote_addr consistent;\n"
		. "        server 127.0.0.1:8082 weight=$weight;\n    }\n";
}

sub in_http {
	my ($inner) = @_;
	return "pid test.pid;\nevents { }\nhttp {\n    %%TEST_GLOBALS_HTTP%%\n"
		. "    $inner\n}\n";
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
