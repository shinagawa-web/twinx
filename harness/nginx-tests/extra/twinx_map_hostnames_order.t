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

my $t = Test::Nginx->new()->has(qw/http map rewrite stream stream_map stream_return/);

my $entries = <<'END';
        default       none;
        *.example.com before;
        .example.org  dot;
        www.*         tail;
        hostnames;
        *.example.com head;
        *.example.net after;
        example.org   exact;
END

my $long = '*.' . 'a' x 45;

my %accepted = (
	'long wildcard after' => "hostnames; $long 1;",
	'same wildcard on both sides' => '*.a 1; .b 2; c.* 3; hostnames; *.a 4; .b 5; c.* 6;',
	'misplaced wildcard before' => 'a.*.b 1; hostnames;',
);

my %refused = (
	'long wildcard before' => ["$long 1; hostnames;", qr/could not build map_hash, you should increase map_hash_bucket_size/],
	'misplaced wildcard after' => ['hostnames; a.*.b 1;', qr/invalid hostname or wildcard "a\.\*\.b"/],
	'same name on both sides' => ['a 1; hostnames; a 2;', qr/conflicting parameter "a"/],
	'dot after name' => ['a 1; hostnames; .a 2;', qr/conflicting parameter "\.a"/],
	'same wildcard before' => ['*.a 1; *.a 2; hostnames;', qr/conflicting parameter "\*\.a"/],
);

my @found = (
	['a.example.com', 'head'],
	['*.example.com', 'before'],
	['example.org', 'exact'],
	['.example.org', 'dot'],
	['a.example.org', 'none'],
	['www.test', 'none'],
	['www.*', 'tail'],
	['a.example.net.', 'after'],
);

$t->plan(2 * (@found + keys(%accepted) + keys(%refused)));

my $maps = join "\n", map { "    map $found[$_][0] \$m$_ {\n$entries    }" } 0 .. $#found;
my $all = join ' ', map { "\$m$_" } 0 .. $#found;

$t->write_file_expand('nginx.conf', <<"END");
%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$maps

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 "[$all]";
        }
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

$maps

    server {
        listen  127.0.0.1:8081;
        return  "[$all]";
    }
}

END

$t->run();

my %answers = (http => http_get('/'), stream => stream('127.0.0.1:' . port(8081))->read());

for my $block (qw/http stream/) {
	my @values = split ' ', $answers{$block} =~ /\[(.*)\]/ ? $1 : '';
	is($values[$_], $found[$_][1], "$block $found[$_][0]") for 0 .. $#found;
}

$t->stop();

for my $block (qw/http stream/) {
	for my $name (sort keys %accepted) {
		like(check($t, $block, $accepted{$name}), qr/test is successful/, "$block $name");
	}

	for my $name (sort keys %refused) {
		my ($map, $error) = @{$refused{$name}};
		like(check($t, $block, $map), $error, "$block $name");
	}
}

sub check {
	my ($t, $block, $map) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('nginx.conf', <<"END");
%%TEST_GLOBALS%%

daemon off;

events {
}

$block {
    map \$remote_addr \$m {
        $map
    }
}

END

	return scalar `$Test::Nginx::NGINX -t -p $d/ -c nginx.conf -e error.log 2>&1`;
}
