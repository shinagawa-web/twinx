#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return upstream_zone/)->plan(4);

my $server = "server {\nlisten 127.0.0.1:8080;\nreturn x;\n}";

like(tested($t, "resolver off;\n$server"), refused(3), 'stream');
like(tested($t, "server {\nresolver off;\nlisten 127.0.0.1:8080;\nreturn x;\n}"),
	refused(4), 'server');
like(tested($t, "upstream u {\nresolver off;\nserver 127.0.0.1:8081;\n}\n$server"),
	refused(4), 'upstream');
like(tested($t, "resolver off;\nupstream u {\nzone u 1m;\n"
	. "server example.com:8081 resolve;\n}\n$server"),
	refused(3), 'stream, for an upstream');

sub refused {
	my ($line) = @_;
	return qr/\[emerg\].*host not found in resolver "off" in \S+off.conf:$line\n/;
}

sub tested {
	my ($t, $stream) = @_;
	my $d = $t->testdir();
	$t->write_file('off.conf', "events { }\nstream {\n$stream\n}\n");
	return `$Test::Nginx::NGINX -t -p $d/ -c off.conf -e error.log -g 'pid test.pid;' 2>&1`;
}
