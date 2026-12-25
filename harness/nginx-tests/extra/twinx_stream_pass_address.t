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

my $t = Test::Nginx->new()->has(qw/http rewrite stream stream_map stream_pass/);

my $port = port(8080);
my $unused = port(8099);

my @refused = (
	["localhost:$port", 'no addresses', 500],
	['localhost', 'no addresses', 500],
	['127.0.0.1', 'no port', 500],
	['127.0.0.1:port', 'invalid port', 500],
	['127.0.0.1:0', 'invalid port', 500],
	['127.0.0.1:65536', 'invalid port', 500],
	['', 'no host', 500],
	['[::1]', 'no port', 500],
	['[::1]:port', 'invalid port', 500],
	['[localhost]:' . $port, 'invalid IPv6 address', 500],
	["[0:0::1]:$unused", undef, 200],
);

my ($map, $servers) = ('', '');

for my $i (0 .. $#refused) {
	my $listen = port(8081 + $i);
	$map .= "        $listen  \"$refused[$i][0]\";\n";
	$servers .= "        listen  127.0.0.1:$listen;\n";
}

$t->write_file_expand('nginx.conf', <<"EOC");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen  127.0.0.1:$port;

        location / {
            return  200  passed;
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format  status  "\$server_port \$status";

    map \$server_port \$to {
        default  127.0.0.1:$port;
$map    }

    server {
        listen  127.0.0.1:8098;
$servers
        pass        \$to;
        access_log  %%TESTDIR%%/status.log status;
    }
}

EOC

$t->run()->plan(1 + 3 * @refused);

like(http_get('/', PeerAddr => '127.0.0.1:' . port(8098)), qr/passed/, 'address with a port');

my @got = map { stream('127.0.0.1:' . port(8081 + $_))->read() } 0 .. $#refused;

$t->stop();

my $log = $t->read_file('error.log');
my $status = $t->read_file('status.log');

for my $i (0 .. $#refused) {
	my ($value, $error, $code) = @{$refused[$i]};
	my $listen = port(8081 + $i);
	my $line = $error ? "$error in pass \"$value\""
		: "port not found for \"[::1]:$unused\"";

	is($got[$i], '', "\"$value\" - closed");
	like($log, qr/\[error\] \S+ \*\d+ \Q$line\E while passing connection to port, client: 127\.0\.0\.1, server: 127\.0\.0\.1:$listen$/m,
		"\"$value\" - error");
	like($status, qr/^$listen $code$/m, "\"$value\" - status");
}
