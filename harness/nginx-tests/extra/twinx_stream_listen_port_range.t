#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ dgram stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_return udp/)->plan(15);

my @address = map { port($_) } 8080 .. 8082;
my @wildcard = map { port($_) } 8083 .. 8084;
my @udp = map { port($_, udp => 1) } 8980 .. 8981;

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    server {
        listen 127.0.0.1:%%PORT_8080%%-%%PORT_8082%%;
        return "address $server_port";
    }

    server {
        listen %%PORT_8083%%-%%PORT_8084%%;
        return "wildcard $server_port";
    }

    server {
        listen 127.0.0.1:%%PORT_8980_UDP%%-%%PORT_8981_UDP%% udp;
        return "udp $server_port";
    }
}

END

$t->run();

for my $p (@address) {
	is(stream("127.0.0.1:$p")->read(), "address $p", "address, port $p");
}

for my $p (@wildcard) {
	is(stream("127.0.0.1:$p")->read(), "wildcard $p", "no address, port $p");
}

for my $p (@udp) {
	is(dgram("127.0.0.1:$p")->io('x'), "udp $p", "udp, port $p");
}

$t->stop();

like(check($t, 'listen 127.0.0.1:9001-9000;'),
	qr/invalid port range in "127\.0\.0\.1:9001-9000" of the "listen" /,
	'range backwards');
like(check($t, 'listen 9000-65536 udp;'),
	qr/invalid port in "9000-65536" of the "listen" /, 'port too large');
like(check($t, 'listen 127.0.0.1:0-9000;'),
	qr/invalid port in "127\.0\.0\.1:0-9000" of the "listen" /, 'port zero');
like(check($t, 'listen 127.0.0.1:9000-;'),
	qr/invalid port in "127\.0\.0\.1:9000-" of the "listen" /, 'no last port');
like(check($t, 'listen -9000;'),
	qr/host not found in "-9000" of the "listen" /, 'no first port');
like(check($t, 'listen 9000-9001-9002;'),
	qr/host not found in "9000-9001-9002" of the "listen" /, 'three ports');
like(check($t, 'listen 127.0.0.1:9000-9002; listen 127.0.0.1:9001;'),
	qr/duplicate listen 127\.0\.0\.1:9001 in /, 'port inside a range');
like(check($t, 'listen 127.0.0.1:9000-9002; listen 127.0.0.1:9001 udp;'),
	qr/syntax is ok/, 'udp port inside a tcp range');

###############################################################################

sub check {
	my ($t, $listen) = @_;
	my $d = $t->testdir();
	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n"
		. "events {\n}\nstream {\n    server {\n        $listen\n"
		. "        return x;\n    }\n}\n");
	return `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
}

###############################################################################
