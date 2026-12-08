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

my $t = Test::Nginx->new()->has(qw/stream stream_return/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    log_format test $server_port;

    open_log_file_cache max=10;

    server {
        listen      127.0.0.1:8080;
        return      ok;
        access_log  %%TESTDIR%%/$server_port.log test;
    }

    server {
        listen      127.0.0.1:8081;
        return      ok;
        access_log  %%TESTDIR%%/$server_port.log test;
        open_log_file_cache off;
    }
}

EOF

$t->run();

my $d = $t->testdir();

sub wait_size {
	my ($name, $size) = @_;
	for (1 .. 50) {
		last if (-s "$d/$name" // 0) >= $size;
		select undef, undef, undef, 0.1;
	}
}

for my $p (8080, 8081) {
	my $port = port($p);
	is(stream("127.0.0.1:$port")->read(), 'ok', "$p first answer");
	wait_size("$port.log", length("$port\n"));
	rename("$d/$port.log", "$d/$port.old");
	is(stream("127.0.0.1:$port")->read(), 'ok', "$p second answer");
}

my ($cached, $plain) = (port(8080), port(8081));
wait_size("$cached.old", 2 * length("$cached\n"));
wait_size("$plain.log", length("$plain\n"));

is($t->read_file("$cached.old"), "$cached\n$cached\n", 'cached file written after rename');
ok(!-e "$d/$cached.log", 'cached file not opened again');
is($t->read_file("$plain.old"), "$plain\n", 'plain renamed file');
is($t->read_file("$plain.log"), "$plain\n", 'plain file opened again');
