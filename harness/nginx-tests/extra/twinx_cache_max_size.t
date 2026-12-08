#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(7);

$t->run_daemon(\&http_daemon, port(8081));
$t->waitforsocket('127.0.0.1:' . port(8081));

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m  max_size=30k;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_valid any 1m;
            add_header X-Cache $upstream_cache_status;
        }
    }
}

END

$t->run();

my $started = time();

is(state('/a'), 'MISS 1', 'a stored');
is(state('/b'), 'MISS 1', 'b stored');
is(state('/a'), 'HIT 1', 'a used again');
is(state('/c'), 'MISS 1', 'c stored');

my $cache = $t->testdir() . '/cache';
select undef, undef, undef, 0.25 while cached($cache) > 2 && time() - $started < 15;

is(state('/c'), 'HIT 1', 'c kept');
is(state('/a'), 'HIT 1', 'a kept');
is(state('/b'), 'MISS 2', 'b removed');

sub state {
	my ($uri) = @_;
	my $r = http_get($uri);
	return 'no answer' unless defined $r;
	my ($cache) = $r =~ /^X-Cache: ([^\x0d]*)\x0d$/mi;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(\d+)/s;
	return join ' ', grep { defined && $_ ne '' } $cache, $body;
}

sub cached {
	my ($dir) = @_;
	opendir(my $dh, $dir) or return 0;
	my $n = grep { -f "$dir/$_" } readdir($dh);
	closedir($dh);
	return $n;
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
			$uri = $1 if /^\S+ (\S+) HTTP/;
			last if /^\x0d?\x0a?$/;
		}

		next if $uri eq '';

		my $count = ++$count{$uri};
		my $body = $count . ('x' x 10000);

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. 'Content-Length: ' . length($body) . "\x0d\x0a"
			. "Connection: close\x0d\x0a\x0d\x0a" . $body;

		close $client;
	}
}
