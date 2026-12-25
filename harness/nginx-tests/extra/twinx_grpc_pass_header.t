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

my %ports = (grpc => 8081, uwsgi => 8082, scgi => 8083);
my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';

my $t = Test::Nginx->new()
	->has(qw/http http_v2 proxy grpc uwsgi scgi/)->plan(11);

my $locations = '';
for my $kind (sort keys %ports) {
	my $pass = "${kind}_pass 127.0.0.1:$ports{$kind};";
	$locations .= <<EOF;
        location /$kind/own {
            $pass
            ${kind}_pass_header Server;
            ${kind}_pass_header Date;
        }

        location /$kind/server {
            $pass
            ${kind}_pass_header Server;
        }

        location /$kind/proxy {
            $pass
            proxy_pass_header Server;
            proxy_pass_header Date;
        }

EOF
}

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    uwsgi_param REQUEST_URI \$request_uri;
    scgi_param REQUEST_URI \$request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

EOF

$t->run_daemon(\&grpc_daemon, port(8081));
$t->run_daemon(\&cgi_daemon, port($_)) for 8082, 8083;
$t->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081 .. 8083;

is(sent('/grpc/own'), 'server: upstream, date: upstream', 'grpc own list');
is(sent('/grpc/server'), 'server: upstream, date: own', 'grpc one header');
is(sent('/grpc/proxy'), 'server: own, date: own', 'grpc proxy_pass_header');
is(sent('/grpc/own/none'), 'server: own, date: own',
	'grpc own list, not sent');
is(sent('/grpc/proxy/none'), 'server: own, date: own',
	'grpc proxy_pass_header, not sent');

for my $kind (qw/uwsgi scgi/) {
	is(sent("/$kind/own"), 'server: upstream, date: upstream',
		"$kind own list");
	is(sent("/$kind/own/none"), 'server: own, date: own',
		"$kind own list, not sent");
	is(sent("/$kind/proxy/none"), 'server: own, date: own',
		"$kind proxy_pass_header, not sent");
}

sub sent {
	my ($uri) = @_;
	my $r = http_get($uri);
	my @server = map { $_ eq 'APP' ? 'upstream' : 'own' }
		$r =~ /^Server: (.*?)\x0d$/mgi;
	my @date = map { $_ eq $date ? 'upstream' : 'own' }
		$r =~ /^Date: (.*?)\x0d$/mgi;
	return "server: @server, date: @date";
}

sub listener {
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

sub grpc_daemon {
	my ($port) = @_;
	my $server = listener($port);
	local $SIG{PIPE} = 'IGNORE';
	my @clients;

	while (my $client = $server->accept()) {
		push @clients, $client;
		($client->sysread(my $buf, 24) || 0) == 24 or next;

		my $c = Test::Nginx::HTTP2->new(1, socket => $client,
			pure => 1, preface => '');
		my $frames = $c->read(all => [{ type => 'HEADERS' }]);
		my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
		next unless $frame;

		$c->h2_settings(0);
		$c->h2_settings(1);
		$c->new_stream({ body => 'ok', headers => [
			{ name => ':status', value => '200', mode => 0 },
			$frame->{headers}{':path'} =~ /none/ ? () : (
				{ name => 'server', value => 'APP', mode => 2 },
				{ name => 'date', value => $date, mode => 2 }),
		]}, $frame->{sid});
	}
}

sub cgi_daemon {
	my ($port) = @_;
	my $server = listener($port);
	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->sysread(my $buf, 65536) or next;
		print $client "Status: 200 OK\r\nContent-Length: 2\r\n"
			. ($buf =~ /none/ ? '' : "Server: APP\r\nDate: $date\r\n")
			. "\r\nok";
		close $client;
	}
}
