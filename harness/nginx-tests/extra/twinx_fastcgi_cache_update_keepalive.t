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

my $t = Test::Nginx->new()->has(qw/http fastcgi cache upstream_keepalive/)
	->plan(11);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path   %%TESTDIR%%/cache  keys_zone=NAME:1m;
    fastcgi_cache_key    $uri;

    upstream u {
        server 127.0.0.1:8081;
        keepalive 8 local;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Status $upstream_cache_status;

        fastcgi_cache NAME;
        fastcgi_cache_valid 1s;
        fastcgi_cache_use_stale updating;
        fastcgi_cache_background_update on;
        fastcgi_keep_conn on;
        fastcgi_param REQUEST_URI $request_uri;

        location /a/ {
            fastcgi_pass u;
        }
        location /b/ {
            fastcgi_pass u;
        }
    }
}

END

$t->write_file('seen', '');
$t->run_daemon(\&fastcgi_daemon, port(8081), $t->testdir());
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

sub record {
	my ($type, $id, $content) = @_;
	return pack('CCnnCx', 1, $type, $id, length $content, 0) . $content;
}

sub param {
	my ($params, $wanted) = @_;

	while (length $params) {
		my @length;
		for (1 .. 2) {
			my $n = unpack('C', $params);
			$n = unpack('N', $params) & 0x7fffffff if $n > 127;
			substr($params, 0, $n > 127 ? 4 : 1, '');
			push @length, $n;
		}
		my $name = substr($params, 0, $length[0], '');
		my $value = substr($params, 0, $length[1], '');
		return $value if $name eq $wanted;
	}

	return '';
}

sub fastcgi_daemon {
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
	my ($last, %number, %got, %params) = (0);

	while (my @ready = $sel->can_read) {
		for my $s (@ready) {
			if ($s == $server) {
				my $new = $server->accept() or next;
				$new->autoflush(1);
				$number{$new} = ++$last;
				$got{$new} = '';
				$params{$new} = '';
				$sel->add($new);
				next;
			}

			if (!$s->sysread($got{$s}, 4096, length $got{$s})) {
				$sel->remove($s);
				delete $number{$s};
				delete $got{$s};
				delete $params{$s};
				$s->close();
				next;
			}

			while (length $got{$s} >= 8) {
				my (undef, $type, $id, $length, $padding) =
					unpack('CCnnC', $got{$s});
				last if length $got{$s} < 8 + $length + $padding;

				my $content = substr($got{$s}, 8, $length);
				substr($got{$s}, 0, 8 + $length + $padding, '');

				$params{$s} .= $content if $type == 4;
				next unless $type == 5 && $length == 0;

				my $uri = param($params{$s}, 'REQUEST_URI');
				$params{$s} = '';

				open my $f, '>>', "$d/seen" or die "Can't open seen: $!\n";
				print $f "$uri $number{$s}\n";
				close $f;

				$s->print(record(6, $id, "Content-Type: text/plain"
					. "\x0d\x0a\x0d\x0aconnection $number{$s}\n")
					. record(6, $id, '')
					. record(3, $id, pack('NCx3', 0, 0)));
			}
		}
	}
}
