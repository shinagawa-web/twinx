#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl map/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');
$t->write_file('semi.conf', "\n;\n");
$t->write_file('nosuch.conf', "\nnosuch 1;\n;\n");
$t->write_file('good.conf', "\nsendfile on;\n");

my $eof = 'unexpected end of file, expecting "}"';
my $eof_word = 'unexpected end of file, expecting ";" or "}"';

my @cases = (
	['unknown directive before an open block',
		"events { }\nnosuch 1;\nhttp {\n",
		"unknown directive \"nosuch\" in $f:2"],
	['unknown directive over several lines before an open block',
		"events { }\nnosuch\n    1\n;\nhttp {\n",
		"unknown directive \"nosuch\" in $f:4"],
	['unknown block left open',
		"events { }\nnosuch\n{\n    error_log \"a;\n",
		"unknown directive \"nosuch\" in $f:3"],
	['server after a server without its "}"',
		"events { }\nhttp {\n    server {\n        listen 127.0.0.1:8080;\n"
		. "    server {\n    }\n}\n",
		"\"server\" directive is not allowed here in $f:5"],
	['server after an upstream without its "}"',
		"events { }\nhttp {\n    upstream u {\n        server 127.0.0.1:8081;\n"
		. "    server {\n    }\n}\n",
		"directive \"server\" is not terminated by \";\" in $f:5"],
	['no "{" before an open block',
		"events;\nhttp {\n",
		"directive \"events\" has no opening \"{\" in $f:1"],
	['wrong number of arguments in an open block',
		"events { }\nhttp {\n    sendfile on off;\n",
		"invalid number of arguments in \"sendfile\" directive in $f:3"],
	['unknown directive before an open quote',
		"events { }\nnosuch 1;\nerror_log \"a;\n",
		"unknown directive \"nosuch\" in $f:2"],
	['unexpected ";" before an open quote',
		"events { };\nerror_log \"a;\n",
		"unexpected \";\" in $f:1"],
	['first of two refused directives',
		"events { }\nhttp {\n    sendfile on off;\n    nosuch 1;\n}\nnosuch2 1;\n}\n",
		"invalid number of arguments in \"sendfile\" directive in $f:3"],

	['syntax error before an unknown directive',
		"events { };\nnosuch 1;\n",
		"unexpected \";\" in $f:1"],
	['unknown directive not finished',
		"events { }\nnosuch 1\n",
		"$eof_word in $f:3"],
	['open http with an ssl listen and no certificate',
		"http {\n    server {\n        listen 127.0.0.1:8080 ssl;\n    }\n",
		"$eof in $f:5"],
	['open upstream without servers',
		"http {\n    upstream u {\n",
		"$eof in $f:3"],
	['open map',
		"events { }\nhttp {\n    map \$uri \$a {\n        nosuch 1;\n",
		"$eof in $f:5"],
	['open location in a location',
		"events { }\nhttp {\n    server {\n        location / {\n"
		. "        location /b {\n        }\n    }\n}\n",
		"$eof in $f:9"],

	['unknown directive before the include of a missing file',
		"events { }\nnosuch 1;\ninclude missing.conf;\n",
		"unknown directive \"nosuch\" in $f:2"],
	['unknown directive after the include of a missing file',
		"events { }\ninclude missing.conf;\nnosuch 1;\n",
		"open() \"$d/missing.conf\" failed (2: No such file or directory) in $f:2"],
	['syntax error in an included file before an open quote',
		"events { }\ninclude semi.conf;\nerror_log \"a;\n",
		"unexpected \";\" in $d/semi.conf:2"],
	['unknown directive before a syntax error in an included file',
		"events { }\ninclude nosuch.conf;\n",
		"unknown directive \"nosuch\" in $d/nosuch.conf:2"],
	['included directive not allowed before an open quote',
		"events { }\ninclude good.conf;\nerror_log \"a;\n",
		"\"sendfile\" directive is not allowed here in $d/good.conf:2"],
	['included directive allowed before an open quote',
		"events { }\nhttp {\n    include good.conf;\n    error_log \"a;\n",
		"$eof_word in $f:5"],
);

$t->plan(@cases + 2);

is(refused($t, $_->[1]), $_->[2], $_->[0]) for @cases;

like(refused($t, "events { };\n", "-g 'nosuch 1;'"),
	qr/^unknown directive "nosuch" in command line/,
	'unknown directive in -g before a syntax error in the file');
is(refused($t, "events { };\n", "-g 'daemon on;'"), "unexpected \";\" in $f:1",
	'good directive in -g before a syntax error in the file');

sub refused {
	my ($t, $conf, $options) = @_;
	my $d = $t->testdir();

	$options //= '';
	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log $options -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
