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
            return 200 "INCLUDED$arg_n";
        }
    }
}

EOC

$t->run_daemon(\&http_daemon, port(8081));
$t->plan(3)->run()->waitforsocket('127.0.0.1:' . port(8081));

my ($during, $body) = get('/page.html');

is($during, 'a INCLUDED1 b', 'include sent before the rest of the page');
is($body, 'a INCLUDED1 b INCLUDED2 end', 'whole page');

(undef, $body) = get('/order.html');

is($body, 'a SLOW b FAST end', 'slower include first');

sub get {
	my ($uri) = @_;

	my $s = http("GET $uri HTTP/1.0" . CRLF . CRLF, start => 1);
	my $sel = IO::Select->new($s);

	my ($buf, $during) = ('', undef);
	while ($sel->can_read(8)) {
		$s->sysread($buf, 65536, length $buf) or last;
		$during = $buf if !defined $during && $buf =~ / b/;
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
	local $SIG{CHLD} = 'IGNORE';

	while (my $client = $server->accept()) {
		if (fork()) {
			close $client;
			next;
		}

		$client->autoflush(1);

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (\S+)/;
			last if /^\x0d?\x0a?$/;
		}

		answer($client, $uri) if $uri;
		close $client;
		exit 0;
	}
}

sub answer {
	my ($client, $uri) = @_;

	select undef, undef, undef, 0.5 if $uri eq '/slow';

	print $client "HTTP/1.0 200 OK" . CRLF
		. "Content-Type: text/html" . CRLF . CRLF;

	if ($uri eq '/slow') {
		print $client 'SLOW';

	} elsif ($uri eq '/fast') {
		print $client 'FAST';

	} elsif ($uri eq '/order.html') {
		print $client 'a <!--#include virtual="/slow" --> b '
			. '<!--#include virtual="/fast" --> end';

	} else {
		print $client 'a <!--#include virtual="/included?n=1" --> b';
		select undef, undef, undef, 1;
		print $client ' <!--#include virtual="/included?n=2" --> end';
	}
}
