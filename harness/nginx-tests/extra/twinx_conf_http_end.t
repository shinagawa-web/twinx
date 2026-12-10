#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');
$t->write_file('buffers.conf', "\n\nproxy_buffers 1 4k;\n\n");
$t->write_file('http.conf', "\nhttp {\n    server {\n        proxy_buffers 1 4k;\n    }\n\n}\n\n");
$t->write_file('pool.conf', "\n\nconnection_pool_size 16k;\n\n");

my $max = 'the maximum of the value of "%s_buffer_size" and one of the "%1$s_buffers"';
my $two = 'there must be at least 2 "%s_buffers"';
my $busy = "\"%s_busy_buffers_size\" must be equal to or greater than $max";
my $all = '"%s_busy_buffers_size" must be less than the size of all "%1$s_buffers" minus one buffer';
my $write = "\"%s_temp_file_write_size\" must be equal to or greater than $max";
my $file = '"%s_max_temp_file_size" must be equal to zero to disable temporary files usage'
	. " or must be equal to or greater than $max";
my $pool = 'the "large_client_header_buffers" size must be equal to or greater than "connection_pool_size"';

$_ =~ s/%s/%1\$s/g for $two, $busy, $all, $write, $file;

my @kinds = (
	['one buffer', 'buffers 1 4k', $two],
	['small busy size', 'busy_buffers_size 1k', $busy],
	['large busy size', 'busy_buffers_size 1m', $all],
	['small write size', 'temp_file_write_size 1k', $write],
	['small file size', 'max_temp_file_size 1k', $file],
);

my @cases;

for my $m (qw/proxy fastcgi scgi uwsgi/) {
	for my $kind (@kinds) {
		my ($name, $set, $message) = @$kind;
		push @cases, ["$m, $name, in location", in_location("${m}_$set;"), sprintf($message, $m) . " in $f:10"];
	}
	push @cases, ["$m, one buffer, in http", in_http("${m}_buffers 1 4k;"), sprintf($two, $m) . " in $f:8"];
	push @cases, ["$m, one buffer, in server", in_server("${m}_buffers 1 4k;"), sprintf($two, $m) . " in $f:8"];
}

push @cases, (
	['proxy, one buffer, in an included file', in_location('include buffers.conf;'),
		sprintf($two, 'proxy') . " in $f:10"],
	['proxy, one buffer, http in an included file', "events { }\ninclude http.conf;\n\n",
		sprintf($two, 'proxy') . " in $d/http.conf:7"],
	['proxy, one buffer, a block after http',
		"http {\n    server {\n        proxy_buffers 1 4k;\n    }\n}\n\nevents {\n}\n",
		sprintf($two, 'proxy') . " in $f:5"],
	['proxy, one buffer, all on one line', "events { }\nhttp { server { proxy_buffers 1 4k; } }\n",
		sprintf($two, 'proxy') . " in $f:2"],
	['large pool, in http', in_http('connection_pool_size 16k;'), "$pool in $f:8"],
	['large pool, in server', in_server('connection_pool_size 16k;'), "$pool in $f:8"],
	['small header buffers, in server', in_server('large_client_header_buffers 4 256;'), "$pool in $f:8"],
	['large pool, in an included file', in_server('include pool.conf;'), "$pool in $f:8"],
);

$t->plan(scalar @cases);

is(refused($t, $_->[1]), $_->[2], $_->[0]) for @cases;

sub in_http {
	return "events { }\nhttp {\n    $_[0]\n    server {\n        listen 127.0.0.1:8080;\n    }\n\n}\n\n";
}

sub in_server {
	return "events { }\nhttp {\n    server {\n        listen 127.0.0.1:8080;\n        $_[0]\n    }\n\n}\n\n";
}

sub in_location {
	return "events { }\nhttp {\n    server {\n        listen 127.0.0.1:8080;\n        location / {\n"
		. "            $_[0]\n        }\n    }\n\n}\n\n";
}

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
