#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(14)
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

        location /a/ {
            proxy_pass http://127.0.0.1:8081/c/;
        }

        location /plain/ {
            proxy_pass http://127.0.0.1:8081;
        }

        location /rewritten/ {
            rewrite ^/rewritten/(.*) /a/$1 last;
        }

        location /page/ {
            error_page 404 "/a/{page}";
            return 404;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon, port(8081));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

is(passed('/a/{x}'), '/c/{x}', 'braces');
is(passed('/a/"x"<y>'), '/c/"x"<y>', 'quotes');
is(passed('/a/x|y^z`'), '/c/x|y^z`', 'other characters');
is(passed("/a/\xc3\xa9"), "/c/\xc3\xa9", 'not ascii');
is(passed('/a//{x}'), '/c/{x}', 'merged slashes');
is(passed('/a/b/../{x}'), '/c/{x}', 'dots');
is(passed('/a/%7Bx%7D'), '/c/%7Bx%7D', 'escaped');
is(passed('/a/%41{x}'), '/c/A%7Bx%7D', 'escaped in part');
is(passed('/a/%0d%0a{x}'), '/c/%0D%0A%7Bx%7D', 'escaped line end');
is(passed('/a/{x}?{y}=%41'), '/c/{x}?{y}=%41', 'escape in arguments only');
is(passed('/plain/{x}'), '/plain/{x}', 'no uri in proxy_pass');
is(passed('/rewritten/{x}'), '/c/%7Bx%7D', 'rewritten');
is(passed('/page/'), '/c/%7Bpage%7D', 'error page');
is(passed('/a/x'), '/c/x', 'nothing to escape');

sub passed {
	my ($uri) = @_;
	my $r = http("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n") // '';
	return $r =~ /\x0d\x0a\x0d\x0a<(.*)>$/s ? $1 : $r;
}

sub http_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $uri = '';
		while (<$client>) {
			$uri = $1 if /^GET (.*) HTTP/;
			last if /^\x0d?\x0a?$/;
		}

		print $client "HTTP/1.0 200 OK\x0d\x0a\x0d\x0a<$uri>";
		close $client;
	}
}
