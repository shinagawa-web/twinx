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

my $t = Test::Nginx->new()
	->has(qw/http rewrite stream stream_return stream_ssl_preread/)->plan(12);

my @names = (
	'localhost',
	'*.star.example plain.example',
	'.star.example .plain.example',
	'star.example *.plain.example',
	'.star.example *.star.example',
);

my @warned = map { "conflicting server name \"$_\" on %s, ignored" }
	qw/.star.example .plain.example star.example .star.example
	*.star.example/;

my @cases = (
	['star.example', 's1', 'bare name of the ignored dotted name'],
	['a.star.example', 's2', 'name below the star'],
	['plain.example', 's2', 'exact name before the dotted name'],
	['a.plain.example', 's4', 'star after the ignored dotted name'],
	['other.example', 's1', 'other name'],
);

my $http = servers('127.0.0.1:8080', 'return 200 ');
my $stream = servers('127.0.0.1:8081', 'ssl_preread on; return ');

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$http
}

stream {
    %%TEST_GLOBALS_STREAM%%

$stream
}

EOF

$t->run();

for (@cases) {
	my ($name, $server, $text) = @$_;

	like(http("GET / HTTP/1.0\nHost: $name\n\n"), qr/\n$server$/,
		"http - $text");
	is(preread($name), $server, "stream - $text");
}

for (['http', port(8080)], ['stream', port(8081)]) {
	my ($module, $port) = @$_;

	is(join("\n", conflicts($t, $port)),
		join("\n", map { sprintf $_, "127.0.0.1:$port" } @warned),
		"$module - warnings in order");
}

sub servers {
	my ($listen, $return) = @_;
	my $n = 0;
	return join "\n", map {
		$n++;
		"server { listen $listen; server_name $_; ${return}s$n; }"
	} @names;
}

sub conflicts {
	my ($t, $port) = @_;
	return $t->read_file('error.log')
		=~ /\[warn\].*?(conflicting server name .* on \S+:$port, .*)$/mg;
}

sub preread {
	my ($name) = @_;

	my $sni = pack('nCn/a*', length($name) + 3, 0, $name);
	my $extensions = pack('n/a*', pack('nn/a*', 0, $sni));
	my $hello = pack('n', 0x0303) . 'r' x 32 . pack('C', 0)
		. pack('nn', 2, 0x002f) . pack('CC', 1, 0) . $extensions;
	my $record = pack('CCn/a*', 1, 0, $hello);

	return stream('127.0.0.1:' . port(8081))
		->io(pack('Cnn/a*', 22, 0x0301, $record));
}
