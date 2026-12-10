#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache split_clients stream stream_split_clients/);
my $d = $t->testdir();
my $f = "$d/test.conf";

$t->write_file('error.log', '');
$t->write_file('inner.conf', "\nnosuch\n1\n;\n");
$t->write_file('empty.conf', "\n\n\n\n\n\n\n\n\n");
$t->write_file('upstream.conf', "\nupstream\nu\n{\n\n}\n\n");

my @cases = (
	['unknown directive', "events { }\nnosuch\n    1\n    2\n;\n",
		"unknown directive \"nosuch\" in $f:5"],
	['unknown directive, ";" after the last word', "events { }\nnosuch 1\n    2;\n",
		"unknown directive \"nosuch\" in $f:3"],
	['unknown block', "events { }\nnosuch\n{\n}\n",
		"unknown directive \"nosuch\" in $f:3"],
	['unknown directive, comments between its words', "events { }\nnosuch # ;\n# ;\n1;\n",
		"unknown directive \"nosuch\" in $f:4"],
	['wrong number of arguments', "events { }\ndaemon\n    on\n    off\n;\n",
		"invalid number of arguments in \"daemon\" directive in $f:5"],
	['wrong number of arguments, one over two lines', "events { }\ndaemon \"a\nb\" c\n;\n",
		"invalid number of arguments in \"daemon\" directive in $f:4"],
	['bad value', "events { }\ndaemon\n    yes\n;\n",
		"invalid value \"yes\" in \"daemon\" directive, it must be \"on\" or \"off\" in $f:4"],
	['directive in the wrong place', "events {\n    listen\n        80\n    ;\n}\n",
		"\"listen\" directive is not allowed here in $f:4"],
	['block for a directive without one', "events { }\ndaemon\n    on\n{\n}\n",
		"directive \"daemon\" is not terminated by \";\" in $f:4"],
	['no block for a directive with one', "events\n\n;\n",
		"directive \"events\" has no opening \"{\" in $f:3"],
	['duplicate directive', "events { }\ndaemon\non;\ndaemon\non\n;\n",
		"\"daemon\" directive is duplicate in $f:6"],
	['include of a missing file', "events { }\ninclude\n    missing.conf\n;\n",
		"open() \"$d/missing.conf\" failed (2: No such file or directory) in $f:4"],
	['include with two arguments', "events { }\ninclude\n    a\n    b;\n",
		"invalid number of arguments in \"include\" directive in $f:4"],
	['unknown directive in an included file', "events { }\ninclude\n    inner.conf;\n",
		"unknown directive \"nosuch\" in $d/inner.conf:4"],
	['server without a listen', "events { }\nstream {\n    server\n    {\n    }\n}\n",
		"no \"listen\" is defined for server in $f:4"],
	['cache path used twice, both lines',
		"events { }\nhttp {\n    proxy_cache_path c\n        keys_zone=a:1m;\n"
		. "    proxy_cache_path\n        c\n        keys_zone=b:1m;\n}\n",
		"the same path name \"$d/c\" used in $f:4 and in $f:7"],
	['empty http upstream', "events { }\nhttp {\n    upstream\n    u\n    {\n\n    }\n\n}\n",
		"no servers are inside upstream in $f:7"],
	['empty stream upstream', "events { }\nstream {\n    upstream\n    u\n    {\n\n    }\n\n}\n",
		"no servers are inside upstream in $f:7"],
	['empty http upstream in an included file', "events { }\nhttp {\n    include upstream.conf;\n}\n",
		"no servers are inside upstream in $d/upstream.conf:6"],
	['empty stream upstream in an included file', "events { }\nstream {\n    include upstream.conf;\n}\n",
		"no servers are inside upstream in $d/upstream.conf:6"],
	['http upstream with an empty included file',
		"events { }\nhttp {\n    upstream u {\n        include empty.conf;\n    }\n}\n",
		"no servers are inside upstream in $f:5"],
	['http upstream with only a backup server',
		"events { }\nhttp {\n    upstream u\n    {\n        server 127.0.0.1:1 backup;\n    }\n}\n",
		"no servers in upstream \"u\" in $f:4"],
	['http split_clients over 100%',
		"events { }\nhttp {\n    split_clients \$remote_addr \$v {\n        60% a;\n        50% b;\n        * c;\n    }\n}\n",
		"percent total is greater than 100% in $f:7"],
	['stream split_clients over 100%',
		"events { }\nstream {\n    split_clients \$remote_addr \$v {\n        60% a;\n        50% b;\n        * c;\n    }\n}\n",
		"percent total is greater than 100% in $f:7"],
);

$t->plan(scalar @cases);

is(refused($t, $_->[1]), $_->[2], $_->[0]) for @cases;

sub refused {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file('test.conf', $conf);

	my $err = `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
	return $err =~ /\[emerg\] (?:\d+#\d+: )?(.*)$/m ? $1 : $err;
}
