#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy ssi rewrite/);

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

        ssi on;

        location / {
            proxy_buffering off;
            proxy_pass http://127.0.0.1:8081;
        }

        location /included {
            return 200 "INCLUDED";
        }
    }
}

EOC

$t->run_daemon(\&http_daemon, port(8081));
$t->plan(4)->run()->waitforsocket('127.0.0.1:' . port(8081));

my ($during, $body) = get('/plain.html');

is($during, 'a one yes b', 'commands sent before the rest of the page');
is($body, 'a one yes b one end', 'whole page');

($during, $body) = get('/include.html');

is($during, 'a one yes b', 'commands before an include sent');
is($body, 'a one yes b INCLUDED one end', 'whole page with an include');

sub get {
	my ($uri) = @_;

	my $s = http("GET $uri HTTP/1.0" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', undef);
	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
		$during = $buf if !defined $during && $buf =~ /yes b/;
	}

	return map { ($_ // '') =~ s/^.*?\x0d\x0a\x0d\x0a//sr } $during, $buf;
}

sub http_daemon {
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
		$client->autoflush(1);

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		next unless $uri;

		print $client "HTTP/1.0 200 OK" . CRLF
			. "Content-Type: text/html" . CRLF . CRLF
			. 'a <!--#set var="v" value="one" --><!--#echo var="v" -->'
			. '<!--#if expr="$v = one" --> yes<!--#else --> no'
			. '<!--#endif --> b';

		select undef, undef, undef, 1;

		print $client ' <!--#include virtual="/included" -->'
			if $uri =~ /include/;
		print $client ' <!--#echo var="v" --> end';
		close $client;
	}
}
