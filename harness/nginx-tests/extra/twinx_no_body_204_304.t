#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http rewrite proxy/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        etag off;

        location = /return/204 { return 204 "some text"; }
        location = /return/304 { return 304 "some text"; }

        location /page/204 { error_page 404 =204 /page; }
        location /page/304 { error_page 404 =304 /page; }

        location /empty/304 { error_page 404 =304 /empty; }

        location /text/204 { error_page 404 =204 /text; }
        location /text/304 { error_page 404 =304 /text; }

        location /proxy/204 { error_page 404 =204 /proxied; }
        location /proxy/304 { error_page 404 =304 /proxied; }

        location = /text { return 200 "a text"; }
        location = /proxied { proxy_pass http://127.0.0.1:8080/next; }
        location = /next { return 200 "next"; }
    }
}

EOF

$t->write_file('page', 'the page');
$t->write_file('empty', '');
$t->run();

###############################################################################

my %length = (return => 9, page => 8, empty => 0, text => 6, proxy => 4);
my @cases = map { my $s = $_; map { [ $_, $s ] } qw/return page text proxy/ }
	(204, 304);

foreach my $case (@cases, [ 'empty', 304 ]) {
	my ($where, $status) = @$case;
	my ($head, $between, $second) = pair("/$where/$status");
	my @told = map { $head =~ /^\Q$_\E: ([^\x0d]*)/m ? $1 : 'none' }
		qw/Content-Length Content-Type Connection/;

	like($head, qr!^HTTP/1\.1 $status !, "$where $status, status");
	is("@told", $status == 204 ? 'none none keep-alive'
		: "$length{$where} text/plain keep-alive", "$where $status, head");
	is($between, '', "$where $status, nothing after the head");
	like($second, qr!^HTTP/1\.1 200 .*\x0d\x0a\x0d\x0anext$!s,
		"$where $status, next answer");
}

$t->done_testing();

###############################################################################

sub pair {
	my ($uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	) or return ('', 'none', '');

	my $got = '';

	$s->syswrite("GET $uri HTTP/1.1\r\nHost: localhost\r\n\r\n");
	while ($got !~ /\r\n\r\n/ && IO::Select->new($s)->can_read(8)) {
		$s->sysread($got, 4096, length $got) or last;
	}

	$s->syswrite("GET /next HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n\r\n");
	while (IO::Select->new($s)->can_read(8)) {
		$s->sysread($got, 4096, length $got) or last;
	}

	my ($head, $rest) = split /\r\n\r\n/, $got, 2;
	my ($between, $second) = ($rest // '') =~ m!^(.*?)(HTTP/1\.1 .*)?$!s;

	return ($head // '', $between, $second // '');
}

###############################################################################
