#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http rewrite stream stream_return/)->plan(6);

my @several = (
	'server_name one.example one.example;',
	'server_name two.example; server_name two.example;',
	'server_name exact.example .exact.example;',
	'server_name .dot.example dot.example *.dot.example;',
	'server_name *.star.example .star.example star.example;',
	'server_name tail.* tail.*;',
	'server_name Case.example case.example;',
	'server_name three.example three.example three.example;',
	'server_name one.example last.example last.example;',
);

my @warned = qw/one.example two.example .exact.example dot.example
	*.dot.example .star.example star.example tail.* case.example
	three.example three.example one.example last.example/;

my $single = 'server_name one.example one.example .one.example;';
my $regex = 'server_name ~^(.+)\.re$ one.example one.example;';

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

@{[ servers('127.0.0.1:8080', @several) ]}
@{[ servers('127.0.0.1:8081', $single) ]}
@{[ servers('127.0.0.1:8082', $regex) ]}
}

stream {
    %%TEST_GLOBALS_STREAM%%

@{[ servers('127.0.0.1:8083', @several) ]}
@{[ servers('127.0.0.1:8084', $single) ]}
@{[ servers('127.0.0.1:8085', $regex) ]}
}

EOF

$t->run();

is(conflicts($t, port(8080)), join(' ', @warned), 'http - several servers');
is(conflicts($t, port(8081)), '', 'http - one server');
is(conflicts($t, port(8082)), 'one.example', 'http - one server, captures');

is(conflicts($t, port(8083)), join(' ', @warned), 'stream - several servers');
is(conflicts($t, port(8084)), '', 'stream - one server');
is(conflicts($t, port(8085)), 'one.example', 'stream - one server, captures');

sub servers {
	my ($listen, @names) = @_;
	return join "\n", map { "server { listen $listen; $_ return 200; }" }
		@names;
}

sub conflicts {
	my ($t, $port) = @_;
	return join ' ', $t->read_file('error.log')
		=~ /\[warn\].*?conflicting server name "(\S+)" on 127\.0\.0\.1:$port, ignored$/mg;
}
