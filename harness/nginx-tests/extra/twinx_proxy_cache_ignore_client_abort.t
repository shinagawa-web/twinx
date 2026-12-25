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

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(2)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Cache $upstream_cache_status always;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_ignore_client_abort on;
            proxy_cache NAME;
            proxy_cache_valid 200 1h;
        }
    }
}

EOF

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

abort('/whole');
abort('/parts');
select undef, undef, undef, 3;

like(http_get('/whole'), qr/X-Cache: HIT.*\x0d\x0a\x0d\x0afirst 1 last$/s,
	'answer after the client left');
like(http_get('/parts'), qr/X-Cache: HIT.*\x0d\x0a\x0d\x0afirst 1 last$/s,
	'answer in parts after the client left');

sub abort {
	my ($uri) = @_;
	my $s = http(<<EOF, start => 1);
GET $uri HTTP/1.0
Host: localhost

EOF
	select undef, undef, undef, 0.3;
	close $s;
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

	my %count;

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my $uri = '';

		while (<$client>) {
			$uri = $1 if /^GET (\S+) HTTP/;
			last if /^\x0d?\x0a?$/;
		}

		next if $uri eq '';

		my $n = ++$count{$uri};

		select undef, undef, undef, 0.8;

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. "Content-Length: 12\x0d\x0a"
			. "Connection: close\x0d\x0a\x0d\x0afirst $n";
		select undef, undef, undef, 0.4 if $uri eq '/parts';
		print $client ' last';

		close $client;
	}
}
