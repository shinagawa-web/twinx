#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use Socket qw/ AF_INET6 SOCK_STREAM /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl proxy rewrite unix/);

my $sock = 'unix:' . $t->testdir() . '/none.sock';

my @passes = (
	[ 'http://127.0.0.1', '80' ],
	[ 'https://127.0.0.1', '443' ],
	[ 'http://127.0.0.1:' . port(8081), port(8081) ],
	[ 'https://127.0.0.1:' . port(8081), port(8081) ],
	[ 'http://127.0.0.1:443', '443' ],
	[ 'https://127.0.0.1:80', '80' ],
	[ 'http://[::1]', '80' ],
	[ 'https://[::1]', '443' ],
	[ 'http://[::1]:' . port(8081), port(8081) ],
	[ "http://$sock", '' ],
	[ "https://$sock:/x", '' ],
	[ 'http://localhost', '80' ],
	[ 'http://u', '80' ],
	[ 'https://u', '443' ],
);

$t->write_file_expand('nginx.conf', <<'EOC' . locations(@passes) . "    }\n}\n");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u {
        server unix:%%TESTDIR%%/none.sock;
    }

    upstream localhost {
        server unix:%%TESTDIR%%/none.sock;
    }

    add_header X-Port "[$proxy_port]" always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

EOC

$t->todo_alerts() unless socket(my $inet6, AF_INET6, SOCK_STREAM, 0);

$t->run()->plan(2 * @passes);

for my $i (0 .. $#passes) {
	my ($url, $port) = @{$passes[$i]};
	(my $name = $url) =~ s/\Q$sock\E/unix:/;
	$name =~ s/:\d{4,}$/:port/;

	like(http_get("/fixed$i"), qr/^X-Port: \[$port\]\x0d$/m, "fixed $name");
	like(http_get("/var$i"), qr/^X-Port: \[$port\]\x0d$/m, "variable $name");
}

sub locations {
	my @passes = @_;
	return join '', map {
		"        location = /fixed$_ { proxy_pass $passes[$_][0]; }\n"
		. "        location = /var$_ { set \$to $passes[$_][0]; proxy_pass \$to; }\n"
	} 0 .. $#passes;
}
