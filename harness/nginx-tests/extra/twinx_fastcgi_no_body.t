#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi cache/)->plan(16)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    fastcgi_param REQUEST_URI $request_uri;

    add_header X-Cache $upstream_cache_status always;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /on/ {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /off/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_buffering off;
        }

        location /cache/ {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_cache one;
            fastcgi_cache_key $request_uri;
            fastcgi_cache_valid any 1m;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon);
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

foreach my $status (204, 304) {
	foreach my $length ('', '/length') {
		my $answer = "$status+" . ($length ? 9 : 'none') . '+0';

		foreach my $where ('on', 'off') {
			my ($first, $second) = pair("/$where/$status$length");
			is("$first $second", "$answer $answer",
				"$status$length, buffering $where");
		}

		my ($first, $second, @cache) = pair("/cache/$status$length");
		is("$first $second", "$answer $answer",
			"$status$length, cache");
		is("@cache", 'MISS HIT', "$status$length, cache status");
	}
}

###############################################################################

sub pair {
	my ($uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	) or return ('none', 'none');

	my (@seen, @cache);

	foreach my $connection ('keep-alive', 'close') {
		$s->syswrite("GET $uri HTTP/1.1\r\nHost: localhost\r\n"
			. "Connection: $connection\r\n\r\n");

		my $got = '';
		my $wait = 8;
		while (IO::Select->new($s)->can_read($wait)) {
			$s->sysread($got, 4096, length $got) or last;
			$wait = 0.3 if $connection ne 'close'
				&& $got =~ /\r\n\r\n/;
		}

		my ($head, $rest) = split /\r\n\r\n/, $got, 2;
		my ($status) = ($head // '') =~ m!^HTTP/1\.1 (\d+)!;
		my ($told) = ($head // '') =~ /^Content-Length: (\d+)/mi;
		push @seen, join '+', $status // 'none', $told // 'none',
			length($rest // '');
		push @cache, ($head // '') =~ /^X-Cache: (\w+)/m;
	}

	return (@seen, @cache);
}

###############################################################################

sub record {
	my ($type, $content) = @_;
	return pack('CCnnCx', 1, $type, 1, length $content, 0) . $content;
}

sub fastcgi_daemon {
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port(8081),
		Listen => 5,
		Reuse => 1
	) or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $params = '';

		while (($client->read(my $head, 8) // 0) == 8) {
			my (undef, $type, undef, $length, $padding)
				= unpack('CCnnC', $head);
			my $data = '';
			$client->read($data, $length + $padding)
				if $length + $padding;
			$params .= $data if $type == 4;
			last if $type == 5 && !$length;
		}

		my ($status, $told) = $params =~ m!/(\d+)(/length)?!;
		next unless $status;

		my $length = $told ? "Content-Length: 9\r\n" : '';
		print $client record(6, "Status: $status None\r\n$length\r\nsome body")
			. record(6, '') . record(3, pack('NCx3', 0, 0));
		close $client;
	}
}

###############################################################################
