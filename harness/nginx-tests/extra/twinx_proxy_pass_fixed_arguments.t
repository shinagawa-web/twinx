#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use IO::Select;
use IO::Socket::UNIX;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy unix/)->plan(10);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081?a=b;
        }
        location /a/ {
            proxy_pass http://127.0.0.1:8081?a=b;
        }
        location /slash/ {
            proxy_pass http://127.0.0.1:8081?a=/b:c;
        }
        location /empty/ {
            proxy_pass http://127.0.0.1:8081?;
        }
        location /group/ {
            proxy_pass http://u?a=b;
        }
        location /unix/ {
            proxy_pass http://unix:%%TESTDIR%%/u.sock:?a=b;
        }
        location /path/ {
            proxy_pass http://127.0.0.1:8081/x?a=b;
        }
    }
}

END

$t->run_daemon(\&backend, $t->testdir() . '/u.sock');
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

is(line('/p?q=1'), 'GET ?a=bp?q=1', 'location /');
is(line('/'), 'GET ?a=b', 'location / without the rest');
is(line('/a/p?q=1'), 'GET ?a=bp?q=1', 'location /a/');
is(line('/a/'), 'GET ?a=b', 'location /a/ without the rest');
is(line('/a/%20'), 'GET ?a=b%20', 'escaped rest');
is(line('/slash/p'), 'GET ?a=/b:cp', 'slash and colon in the arguments');
is(line('/empty/p?q=1'), 'GET ?p?q=1', 'empty arguments');
is(line('/group/p?q=1'), 'GET ?a=bp?q=1 u', 'upstream block');
is(line('/unix/p?q=1'), 'GET ?a=bp?q=1 localhost', 'unix socket');
is(line('/path/p?q=1'), 'GET /x?a=bp?q=1', 'path and arguments');

sub line {
	my ($uri) = @_;
	my $r = http_get($uri) || '';
	return $1 if $r =~ /^X-Line: (.*?)\x0d$/m;
	return $r =~ m!^HTTP/\S+ (\d+)! ? $1 : $r;
}

sub backend {
	my ($path) = @_;

	my $inet = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	my $unix = IO::Socket::UNIX->new(Local => $path, Listen => 5)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $select = IO::Select->new($inet, $unix);

	while (my @ready = $select->can_read()) {
		foreach my $listen (@ready) {
			my $client = $listen->accept() or next;
			$client->autoflush(1);

			my ($line, $host) = ('', '');
			while (<$client>) {
				last if /^\x0d?\x0a?$/;
				$line = $1 if /^(\S+ \S+) HTTP/;
				$host = " $1" if /^Host: ([a-z]+)\x0d/i;
			}

			print $client "HTTP/1.1 200 OK\x0d\x0a" .
				"X-Line: $line$host\x0d\x0a" .
				"Content-Length: 0\x0d\x0a" .
				"Connection: close\x0d\x0a\x0d\x0a"
				if $line;

			close $client;
		}
	}
}
