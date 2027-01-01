#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX ();

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_start http_end /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy scgi uwsgi cache/)->plan(15)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path   %%TESTDIR%%/proxy  keys_zone=proxy:1m;
    scgi_cache_path    %%TESTDIR%%/scgi   keys_zone=scgi:1m;
    uwsgi_cache_path   %%TESTDIR%%/uwsgi  keys_zone=uwsgi:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C $upstream_cache_status always;

        location /proxy {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache proxy;
            proxy_cache_key $uri;
            proxy_cache_valid 200 1s;
            proxy_cache_use_stale updating;
        }

        location /scgi {
            scgi_pass 127.0.0.1:8081;
            scgi_param REQUEST " $uri ";
            scgi_cache scgi;
            scgi_cache_key $uri;
            scgi_cache_valid 200 1s;
            scgi_cache_use_stale updating;
        }

        location /uwsgi {
            uwsgi_pass 127.0.0.1:8081;
            uwsgi_param REQUEST " $uri ";
            uwsgi_cache uwsgi;
            uwsgi_cache_key $uri;
            uwsgi_cache_valid 200 1s;
            uwsgi_cache_use_stale updating;
        }
    }
}

EOF

my $d = $t->testdir();

$t->run_daemon(\&daemon, port(8081), $d);
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

my @uris = qw!/proxy /scgi /uwsgi!;

is(brief(http_get($_)), 'MISS old', "$_ stored") for @uris;

select undef, undef, undef, 2.2;

for my $uri (@uris) {
	my $s = http_start("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n");
	my $head = '';
	while ($head !~ /\x0d\x0a\x0d\x0aZ/ && IO::Select->new($s)->can_read(5)) {
		$s->sysread($head, 65536, length $head) or last;
	}

	is(brief(http_get($uri)), 'UPDATING old', "$uri during the body");
	is(count($uri), 2, "$uri requests to the server");

	open my $f, '>', "$d/go" . ($uri =~ tr!/!_!r) or die;
	close $f;
	$head .= http_end($s) // '';
	is(($head =~ tr/Z//), 20000, "$uri whole new answer");
	like(brief(http_get($uri)), qr/^(?:HIT|EXPIRED) Z{20000}$/,
		"$uri after the body");
}

undef $t;

sub brief {
	my ($r) = @_;
	my ($c) = $r =~ /^X-C: (\w+)/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0a(.*)/s;
	return ($c // '') . ' ' . ($body // '');
}

sub count {
	my ($uri) = @_;
	return scalar grep { $_ eq $uri } split /\n/, $t->read_file('seen');
}

sub daemon {
	my ($port, $d) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	my %count;

	while (my $client = $server->accept()) {
		$client->autoflush(1);

		my ($req, $uri) = ('');
		while (!defined $uri && $client->sysread($req, 4096, length $req)) {
			$uri = $1 if $req =~ m! (/\w+) !;
		}
		next unless defined $uri;

		open my $f, '>>', "$d/seen" or die;
		print $f "$uri\n";
		close $f;

		my $n = ++$count{$uri};
		my $pid = fork();

		if (defined $pid && $pid == 0) {
			my $len = $n == 1 ? 3 : 20000;
			my $line = $uri eq '/proxy' ? 'HTTP/1.1 200 OK' : 'Status: 200 OK';
			print $client "$line\x0d\x0aContent-Length: $len\x0d\x0a"
				. "Connection: close\x0d\x0a\x0d\x0a"
				. ($n == 1 ? 'old' : 'Z' x 10000);
			if ($n == 2) {
				my $go = "$d/go" . ($uri =~ tr!/!_!r);
				for (1 .. 100) {
					last if -e $go;
					select undef, undef, undef, 0.1;
				}
			}
			print $client 'Z' x 10000 if $n > 1;
			close $client;
			POSIX::_exit(0);
		}

		close $client;
	}
}
