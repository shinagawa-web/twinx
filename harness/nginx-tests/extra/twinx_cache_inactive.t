#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# proxy_cache_path inactive=: an entry not used for that time is removed,
# and the next request for it goes to the upstream again.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(6);

$t->run_daemon(\&http_daemon, port(8081));
$t->waitforsocket('127.0.0.1:' . port(8081));

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m  inactive=2s;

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

###############################################################################

is(state('/unused'), 'MISS 1', 'first request');
is(state('/unused'), 'HIT 1', 'cached');
is(state('/used'), 'MISS 1', 'first request, used');

# Used every second, an entry stays past inactive.
my @used = map { select undef, undef, undef, 1; state('/used') } 1 .. 3;
is("@used[1, 2]", 'HIT 1 HIT 1', 'used, kept past inactive');

# nginx's cache manager removes what is inactive on its next run: it runs
# when it starts, and then, with an empty cache, 10 seconds later.
select undef, undef, undef, 0.5 while time() - $started < 12;

is(state('/unused'), 'MISS 2', 'inactive, removed');
is(state('/unused'), 'HIT 2', 'stored again');

###############################################################################

sub state {
	my ($uri) = @_;
	my $r = http_get($uri);
	return 'no answer' unless defined $r;
	my ($cache) = $r =~ /^X-Cache: ([^\x0d]*)\x0d$/mi;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)$/s;
	return join ' ', grep { defined && $_ ne '' } $cache, $body;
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

		my $body = ++$count{$uri};

		print $client "HTTP/1.1 200 OK\x0d\x0a"
			. 'Content-Length: ' . length($body) . "\x0d\x0a"
			. "Connection: close\x0d\x0a\x0d\x0a" . $body;

		close $client;
	}
}

###############################################################################
