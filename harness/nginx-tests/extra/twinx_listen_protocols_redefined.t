#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 stream stream_return/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');

my $ok = 'test is successful';
my $redefined = 'protocol options redefined for';
my $deprecated = 'the "listen ... http2" directive is deprecated, use the "http2" directive instead';

my @cases = (
	['http proxy_protocol, then without, then again',
		http_conf("listen 127.0.0.1:8080 proxy_protocol;", "listen 127.0.0.1:8080;", "listen 127.0.0.1:8080 proxy_protocol;"),
		"$redefined 127.0.0.1:8080 in $f:12\n$ok"],
	['http proxy_protocol, then without and with backlog',
		http_conf("listen 127.0.0.1:8080 proxy_protocol;", "listen 127.0.0.1:8080 backlog=10;"),
		"$redefined 127.0.0.1:8080 in $f:8\n$ok"],
	['http backlog, then http2 without options',
		http_conf("listen 127.0.0.1:8080 backlog=10;", "listen 127.0.0.1:8080 http2;"),
		"$deprecated in $f:8\n$redefined 127.0.0.1:8080 in $f:8\n$ok"],
	['http plain, then proxy_protocol twice',
		http_conf("listen 127.0.0.1:8080;", "listen 127.0.0.1:8080 proxy_protocol;", "listen 127.0.0.1:8080 proxy_protocol;"),
		"$redefined 127.0.0.1:8080 in $f:12\n$ok"],
	['http plain, then proxy_protocol',
		http_conf("listen 127.0.0.1:8080;", "listen 127.0.0.1:8080 proxy_protocol;"), $ok],
	['http proxy_protocol, then plain',
		http_conf("listen 127.0.0.1:8080 proxy_protocol;", "listen 127.0.0.1:8080;"), $ok],
	['http proxy_protocol and plain on two ports',
		http_conf("listen 127.0.0.1:8080 proxy_protocol;", "listen 127.0.0.1:8081;"), $ok],
	['stream proxy_protocol, then without and with backlog',
		stream_conf("listen 127.0.0.1:8090 proxy_protocol;", "listen 127.0.0.1:8090 backlog=10;"),
		"$redefined 127.0.0.1:8090 in $f:9\n$ok"],
	['stream proxy_protocol, then without, then again',
		stream_conf("listen 127.0.0.1:8090 proxy_protocol;", "listen 127.0.0.1:8090;", "listen 127.0.0.1:8090 proxy_protocol;"),
		"$redefined 127.0.0.1:8090 in $f:14\n$ok"],
	['stream proxy_protocol, then udp on the same port',
		stream_conf("listen 127.0.0.1:8090 proxy_protocol;", "listen 127.0.0.1:8090 udp;"), $ok],
);

$t->plan(scalar @cases);

for (@cases) { my $got = said($t, $_->[1]); (my $n = $got) =~ s/[\n#]/ | /g; is($got, $_->[2], "$_->[0] GOT $n"); }

sub http_conf {
	my (@listens) = @_;
	my $n = 0;
	my $servers = join '', map { $n++; "    server {\n        $_\n        server_name s$n;\n    }\n" } @listens;
	return "events { }\nhttp {\n$servers}\n";
}

sub stream_conf {
	my (@listens) = @_;
	my $n = 0;
	my $servers = join '', map { $n++; "    server {\n        $_\n        server_name s$n;\n        return x;\n    }\n" } @listens;
	return "events { }\nstream {\n$servers}\n";
}

sub said {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	my @lines = $err =~ /\[warn\] (?:\d+#\d+: )?(.*)$/mg;
	push @lines, $1 if $err =~ /(test is successful)/;
	return @lines ? join("\n", @lines) : $err;
}

###############################################################################
