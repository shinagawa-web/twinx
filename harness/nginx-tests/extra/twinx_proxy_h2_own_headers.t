#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/)->plan(18);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        proxy_http_version 2;

        location /server {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_header Server;
        }

        location /date {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_header Date;
        }

        location /both {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_header Server;
            proxy_pass_header Date;
        }

        location /added {
            proxy_pass http://127.0.0.1:8081;
            proxy_pass_header Server;
            add_header Server added;
        }

        location /http1 {
            proxy_pass http://127.0.0.1:8082;
            proxy_http_version 1.1;
            proxy_pass_header Server;
            proxy_pass_header Date;
        }
    }
}

EOC

$t->run_daemon(\&http2_daemon, port(8081));
$t->run_daemon(\&http_daemon, port(8082));
$t->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';

for my $uri ('/server', '/date', '/both') {
	my ($server, $sent) = fields($uri);
	like($server, qr/^[^,]+$/, "$uri own server");
	like($sent, qr/^\w+, \d+ \w+ (?!2015)\d+ [\d:]+ GMT$/, "$uri own date");
}

my ($server, $sent) = fields('/server?sent');
is($server, 'upstream', 'server of upstream');
unlike($sent, qr/2015/, 'date not passed');

($server, $sent) = fields('/date?sent');
unlike($server, qr/upstream/, 'server not passed');
is($sent, $date, 'date of upstream');

($server, $sent) = fields('/both?sent');
is($server, 'upstream', 'both, server of upstream');
is($sent, $date, 'both, date of upstream');

($server, $sent) = fields('/added');
like($server, qr/^[^,]+, added$/, 'own server and added one');
like($sent, qr/GMT$/, 'own date with added server');

($server, $sent) = fields('/http1');
is($server, '', 'http1, no server');
is($sent, '', 'http1, no date');

($server, $sent) = fields('/http1?sent');
is($server, 'upstream', 'http1, server of upstream');
is($sent, $date, 'http1, date of upstream');

sub fields {
	my ($uri) = @_;
	my $r = http_get($uri) || '';
	return map { join ', ', $r =~ /^$_: (.*?)\x0d$/mgi } qw/Server Date/;
}

sub listening {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";
	return $server;
}

sub http_daemon {
	my ($port) = @_;
	my $server = listening($port);
	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $line = <$client> // next;
		while (<$client>) { last if /^\x0d?\x0a$/; }

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. ($line =~ /sent/ ? "Server: upstream\x0d\x0a"
			. "Date: Thu, 01 Jan 2015 00:00:00 GMT\x0d\x0a" : '')
			. "Content-Length: 2\x0d\x0aConnection: close\x0d\x0a\x0d\x0aok";
		close $client;
	}
}

sub http2_daemon {
	my ($port) = @_;
	my $server = listening($port);
	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		$client->sysread(my $buf, 24) == 24 or next;

		my $c = Test::Nginx::HTTP2->new(1, socket => $client,
			pure => 1, preface => '');

		my $frames = $c->read(all => [{ type => 'HEADERS' }]);
		my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
		my @sent = $frame->{headers}{':path'} =~ /sent/ ? (
			{ name => 'server', value => 'upstream' },
			{ name => 'date', value => 'Thu, 01 Jan 2015 00:00:00 GMT' }
		) : ();

		$c->h2_settings(0);
		$c->h2_settings(1);
		$c->new_stream({ body => 'ok', headers => [
			{ name => ':status', value => '200' }, @sent
		]}, $frame->{sid});

		while (IO::Select->new($client)->can_read(2)) {
			$client->sysread($buf, 4096) or last;
		}
		close $client;
	}
}
