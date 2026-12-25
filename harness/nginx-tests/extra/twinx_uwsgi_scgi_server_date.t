#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my %ports = (uwsgi => 8081, scgi => 8082);
my $date = 'Thu, 01 Jan 2015 00:00:00 GMT';

my $t = Test::Nginx->new()->has(qw/http uwsgi scgi cache/)->plan(18);

my $locations = '';
for my $kind (sort keys %ports) {
	my $pass = "${kind}_pass 127.0.0.1:$ports{$kind};";
	$locations .= <<EOF;
        location /$kind/default {
            $pass
        }

        location /$kind/hide_server {
            $pass
            ${kind}_hide_header Server;
        }

        location /$kind/hide_both {
            $pass
            ${kind}_hide_header Server;
            ${kind}_hide_header Date;
        }

        location /$kind/pass_server {
            $pass
            ${kind}_pass_header Server;
        }

        location /$kind/hide_pass {
            $pass
            ${kind}_hide_header Server;
            ${kind}_hide_header Date;
            ${kind}_pass_header Date;
        }

        location /$kind/cache {
            $pass
            ${kind}_cache $kind;
            ${kind}_cache_key \$uri;
            ${kind}_cache_valid 200 1m;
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

    uwsgi_cache_path %%TESTDIR%%/uwsgi keys_zone=uwsgi:1m;
    scgi_cache_path %%TESTDIR%%/scgi keys_zone=scgi:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations    }
}

EOF

$t->run_daemon(\&cgi_daemon, port($_)) for 8081, 8082;
$t->run();

$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

for my $kind (sort keys %ports) {
	is(sent("/$kind/default"), 'server: upstream, date: upstream',
		"$kind default");
	is(sent("/$kind/default/none"), 'server: own, date: own',
		"$kind default, not sent");
	is(sent("/$kind/default/date"), 'server: own, date: upstream',
		"$kind default, only date sent");
	is(sent("/$kind/hide_server"), 'server: own, date: upstream',
		"$kind hide server");
	is(sent("/$kind/hide_both"), 'server: own, date: own',
		"$kind hide both");
	is(sent("/$kind/pass_server"), 'server: upstream, date: upstream',
		"$kind pass server");
	is(sent("/$kind/hide_pass"), 'server: own, date: upstream',
		"$kind hide and pass");
	is(sent("/$kind/cache"), 'server: upstream, date: upstream',
		"$kind cache miss");
	is(sent("/$kind/cache"), 'server: upstream, date: upstream',
		"$kind cache hit");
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

sub cgi_daemon {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";
	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->sysread(my $buf, 65536) or next;
		print $client "Status: 200 OK\r\nContent-Length: 2\r\n"
			. ($buf =~ m!/none|/date! ? '' : "Server: APP\r\n")
			. ($buf =~ m!/none! ? '' : "Date: $date\r\n")
			. "\r\nok";
		close $client;
	}
}
