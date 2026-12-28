#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use POSIX ();

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(8)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path        %%TESTDIR%%/cache  keys_zone=NAME:1m;
    fastcgi_cache             NAME;
    fastcgi_cache_key         $arg_k;
    fastcgi_cache_revalidate  on;

    fastcgi_param  KIND  $arg_k;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location / {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /valid {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_valid 200 1h;
        }

        location /ignore {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_valid 200 1h;
            fastcgi_ignore_headers X-Accel-Expires;
        }

        location /background {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache_background_update on;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

is(states('/', 'control'), 'MISS REVALIDATED HIT', 'Cache-Control of the 304');
is(states('/', 'expires'), 'MISS REVALIDATED HIT', 'Expires of the 304');
is(states('/', 'accel'), 'MISS REVALIDATED HIT', 'X-Accel-Expires of the 304');
is(states('/valid', 'past'), 'MISS REVALIDATED REVALIDATED',
	'the 304 before fastcgi_cache_valid');
is(states('/valid', 'bare'), 'MISS REVALIDATED REVALIDATED',
	'the stored headers before fastcgi_cache_valid');
is(states('/ignore', 'ignored'), 'MISS REVALIDATED HIT',
	'fastcgi_cache_valid last');
is(states('/background', 'window'), 'MISS REVALIDATED STALE',
	'stale-while-revalidate of the 304');
is(states('/', 'failing'), 'MISS STALE STALE',
	'stale-if-error of the stored answer');

sub states {
	my ($uri, $kind) = @_;
	return join ' ', map {
		(http_get("$_?k=$kind") // '') =~ /^X-C: (\w+)/m ? $1 : 'none'
	} '/', $uri, $uri;
}

sub fastcgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my ($id, $params) = (1, '');

		while (defined(my $h = readn($client, 8))) {
			(undef, my $type, $id, my $len, my $pad) = unpack('CCnnC', $h);
			my $data = readn($client, $len + $pad) // last;
			$params .= substr($data, 0, $len) if $type == 4;
			last if $type == 5 && $len == 0;
		}

		my ($kind) = $params =~ /KIND(control|expires|accel|past|bare|ignored|window|failing)/;
		next unless $kind;

		my $renewal = $params =~ /HTTP_IF_NONE_MATCH/;
		next if $renewal && $kind eq 'failing';

		my $out = $renewal
			? "Status: 304 Not Modified\r\n" . renewal($kind) . "\r\n"
			: "Status: 200 OK\r\n" . stored($kind)
				. "ETag: \"x\"\r\nContent-Length: 2\r\n\r\nok";

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

		close $client;
	}
}

sub stored {
	my ($kind) = @_;
	return "X-Accel-Expires: \@1\r\n" if $kind ne 'failing';
	return 'X-Accel-Expires: @' . (time() - 1) . "\r\n"
		. "Cache-Control: stale-if-error=60\r\n";
}

sub renewal {
	my ($kind) = @_;
	my $later = POSIX::strftime('%a, %d %b %Y %H:%M:%S GMT', gmtime(time() + 60));
	my %fields = (
		control => "Cache-Control: max-age=60\r\n",
		expires => "Expires: $later\r\n",
		accel => "X-Accel-Expires: 60\r\n",
		past => "X-Accel-Expires: \@1\r\n",
		window => 'X-Accel-Expires: @' . (time() - 1) . "\r\n"
			. "Cache-Control: stale-while-revalidate=60\r\n",
	);
	return $fields{$kind} // '';
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}
