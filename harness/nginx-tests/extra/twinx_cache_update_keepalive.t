#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use IO::Select;

my $t = Test::Nginx->new()->has(qw/http proxy cache upstream_keepalive/)
	->plan(11);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    proxy_cache_key    $uri;

    upstream u {
        server 127.0.0.1:8081;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Status $upstream_cache_status;

        proxy_cache NAME;
        proxy_cache_valid 1s;
        proxy_cache_use_stale updating;
        proxy_cache_background_update on;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        location /a/ {
            proxy_pass http://u;
        }
        location /b/ {
            proxy_pass http://u;
        }
    }
}

END

$t->write_file('seen', '');
$t->run_daemon(\&http_daemon, port(8081), $t->testdir());
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my $first = over($t, '/a/x', 'MISS');
my $second = over($t, '/b/x', 'MISS');
isnt($second, $first, 'a connection for each location');

select undef, undef, undef, 2.1;

my $update = over($t, '/a/x', 'STALE');
is($update, $first, 'update, connection of its location');
is(over($t, '/a/new', 'MISS'), $update, 'request after the update');

$update = over($t, '/b/x', 'STALE');
is($update, $second, 'update in the other location');
is(over($t, '/b/new', 'MISS'), $update, 'request in the other location');

sub over {
	my ($t, $uri, $status) = @_;
	my $before = () = seen($t, $uri);

	like(http_get($uri), qr/^X-Status: $status\x0d$/m, "$uri $status");

	for (1 .. 100) {
		last if (() = seen($t, $uri)) > $before;
		select undef, undef, undef, 0.02;
	}

	select undef, undef, undef, 0.1;

	my @n = seen($t, $uri);
	return @n > $before ? $n[-1] : 'none';
}

sub seen {
	my ($t, $uri) = @_;
	return $t->read_file('seen') =~ /^\Q$uri\E (\d+)$/mg;
}

sub http_daemon {
	my ($port, $d) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $sel = IO::Select->new($server);
	my ($last, %number, %got) = (0);

	while (my @ready = $sel->can_read) {
		for my $s (@ready) {
			if ($s == $server) {
				my $new = $server->accept() or next;
				$new->autoflush(1);
				$number{$new} = ++$last;
				$got{$new} = '';
				$sel->add($new);
				next;
			}

			if (!$s->sysread($got{$s}, 4096, length $got{$s})) {
				$sel->remove($s);
				delete $number{$s};
				delete $got{$s};
				$s->close();
				next;
			}

			next unless $got{$s} =~ s/^GET (\S+).*?\x0d\x0a\x0d\x0a//s;

			open my $f, '>>', "$d/seen" or die "Can't open seen: $!\n";
			print $f "$1 $number{$s}\n";
			close $f;

			my $body = "connection $number{$s}\n";
			$s->print("HTTP/1.1 200 OK\x0d\x0aContent-Length: "
				. length($body) . "\x0d\x0a\x0d\x0a$body");
		}
	}
}
