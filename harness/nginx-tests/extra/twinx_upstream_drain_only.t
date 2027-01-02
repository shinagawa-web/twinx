#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;
use IO::Socket::INET;

my $t = Test::Nginx->new()->has(qw/http fastcgi memcached proxy/)
	->has(qw/upstream_sticky/)->plan(12);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream proxy {
        server 127.0.0.1:8081 route=1 drain;
        sticky route $arg_sticky;
    }
    upstream fastcgi {
        server 127.0.0.1:8082 route=1 drain;
        sticky route $arg_sticky;
    }
    upstream memcached {
        server 127.0.0.1:8083 route=1 drain;
        sticky route $arg_sticky;
    }
    upstream refused {
        server 127.0.0.1:8084 route=1 drain;
        sticky route $arg_sticky;
    }

    log_format states '$uri $upstream_addr $upstream_status';
    access_log %%TESTDIR%%/states.log states;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /proxy {
            proxy_pass http://proxy;
        }
        location /fastcgi {
            fastcgi_pass fastcgi;
        }
        location /memcached {
            set $memcached_key a;
            memcached_pass memcached;
        }
        location /refused/proxy {
            proxy_pass http://refused;
        }
        location /refused/fastcgi {
            fastcgi_pass refused;
        }
        location /refused/memcached {
            set $memcached_key a;
            memcached_pass refused;
        }
    }
}

END

my %answers = (
	8081 => "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nanswer",
	8082 => pack('CCnnCC', 1, 6, 1, 8, 0, 0) . "\r\n\r\nansw"
		. pack('CCnnCC', 1, 6, 1, 2, 0, 0) . 'er'
		. pack('CCnnCC', 1, 3, 1, 8, 0, 0) . "\0" x 8,
	8083 => "VALUE a 0 6\r\nanswer\r\nEND\r\n",
);

$t->run_daemon(\&daemon, port($_), $answers{$_}) for sort keys %answers;
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for sort keys %answers;

for my $kind (qw/proxy fastcgi memcached/) {
	like(http_get("/$kind?sticky=1"), qr/ 200 .*answer/s, "$kind: sticky");
	like(http_get("/$kind"), qr/ 502 /, "$kind: not sticky");
	like(http_get("/refused/$kind?sticky=1"), qr/ 502 /, "$kind: refused");
}

$t->stop();

my $refused = '127.0.0.1:' . port(8084);
my $log = $t->read_file('states.log');
like($log, qr!^/refused/$_ \Q$refused\E 502$!m, "$_: asked once")
	for qw/proxy fastcgi memcached/;

sub daemon {
	my ($port, $answer) = @_;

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
		$client->sysread(my $got, 4096) and print $client $answer;
		close $client;
	}
}
