#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::IP;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/mail imap smtp/)->plan(17);

my @address = map { port($_) } 8080 .. 8082;
my @wildcard = map { port($_) } 8083 .. 8084;

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

mail {
    auth_http http://127.0.0.1:%%PORT_8099%%/;

    server {
        listen 127.0.0.1:%%PORT_8080%%-%%PORT_8082%%;
        protocol smtp;
        server_name address;
    }

    server {
        listen %%PORT_8083%%-%%PORT_8084%%;
        protocol smtp;
        server_name wildcard;
    }
}

END

$t->run();

for my $p (@address) {
	like(greeting($p), qr/^220 address /, "address, port $p");
}

for my $p (@wildcard) {
	like(greeting($p), qr/^220 wildcard /, "no address, port $p");
}

$t->stop();

my $imap = 'protocol imap;';

like(check($t, "listen 127.0.0.1:9001-9000; $imap"),
	qr/invalid port range in "127\.0\.0\.1:9001-9000" of the "listen" /,
	'range backwards');
like(check($t, "listen 9000-65536; $imap"),
	qr/invalid port in "9000-65536" of the "listen" /, 'port too large');
like(check($t, "listen 127.0.0.1:0-9000; $imap"),
	qr/invalid port in "127\.0\.0\.1:0-9000" of the "listen" /, 'port zero');
like(check($t, "listen 127.0.0.1:9000-; $imap"),
	qr/invalid port in "127\.0\.0\.1:9000-" of the "listen" /, 'no last port');
like(check($t, "listen -9000; $imap"),
	qr/host not found in "-9000" of the "listen" /, 'no first port');
like(check($t, "listen 9000-9001-9002; $imap"),
	qr/host not found in "9000-9001-9002" of the "listen" /, 'three ports');
like(check($t, "listen 127.0.0.1:9000-9002; listen 127.0.0.1:9001; $imap"),
	qr/duplicate "127\.0\.0\.1:9001" address and port pair in /,
	'port inside a range');
like(check($t, "listen 127.0.0.1:9000-9002; $imap }\n"
	. "    server {\n        listen 127.0.0.1:9002-9003; $imap"),
	qr/duplicate "127\.0\.0\.1:9002" address and port pair in /,
	'ranges of two servers overlap');
like(check($t, 'listen 127.0.0.1:143-145;'),
	qr/syntax is ok/, 'protocol of the first port');
like(check($t, 'listen 127.0.0.1:142-143;'),
	qr/unknown mail protocol for server in /, 'protocol of a later port');
like(check($t, "listen 127.0.0.1:9000-9002 bind; $imap"),
	qr/syntax is ok/, 'range with a parameter');
like(check($t, "listen [::1]:9000-9002; $imap"),
	qr/syntax is ok/, 'range of an IPv6 address');

###############################################################################

sub greeting {
	my ($port) = @_;
	my $s = IO::Socket::IP->new(Proto => 'tcp', PeerAddr => "127.0.0.1:$port")
		or return 'refused';
	return <$s> // '';
}

sub check {
	my ($t, $server) = @_;
	my $d = $t->testdir();
	$t->write_file_expand('test.conf', "%%TEST_GLOBALS%%\n"
		. "events {\n}\nmail {\n    auth_http 127.0.0.1:%%PORT_8099%%;\n"
		. "    server {\n        $server\n    }\n}\n");
	return `$Test::Nginx::NGINX -p $d/ -c test.conf -e test.log -t 2>&1`;
}

###############################################################################
