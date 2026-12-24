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

my @kinds = qw/proxy fastcgi scgi uwsgi/;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi cache map/)
	->plan(12 * @kinds);

my ($paths, $locations) = ('', '');

for my $i (0 .. $#kinds) {
	my $k = $kinds[$i];
	my $pass = ($k eq 'proxy' ? 'http://' : '') . '127.0.0.1:' . (8081 + $i);

	my $common = <<EOF;
            ${k}_pass $pass;
            ${k}_cache $k;
            ${k}_cache_key \$uri;
            ${k}_cache_valid any 1m;
EOF
	$common .= "            ${k}_param REQUEST_URI \$request_uri;\n"
		unless $k eq 'proxy';

	$paths .= "    ${k}_cache_path %%TESTDIR%%/$k keys_zone=$k:1m;\n";
	$locations .= <<EOF;
        location /$k/header {
$common
            ${k}_no_cache \$upstream_http_x_no_store;
        }

        location /$k/status {
$common
            ${k}_no_cache \$refused;
        }

        location /$k/uses {
$common
            ${k}_cache_min_uses 2;
            ${k}_cache_bypass \$arg_b;
            ${k}_no_cache \$arg_n;
        }
EOF
}

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$paths
    map "\$upstream_status \$status" \$refused {
        default    0;
        "404 404"  1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-Cache-Status \$upstream_cache_status always;

$locations
    }
}

EOF

$t->run_daemon(\&daemon, $kinds[$_], port(8081 + $_)) for 0 .. $#kinds;
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081 + $_)) for 0 .. $#kinds;

for my $k (@kinds) {
	my ($n) = first(get("/$k/header?x=1"), "$k header, not stored");
	is(get("/$k/header"), 'MISS ' . ($n + 1), "$k no header, stored");
	is(get("/$k/header?x=1"), 'HIT ' . ($n + 1), "$k hit");

	$n = first(get("/$k/status?s=404"), "$k 404, not stored");
	is(get("/$k/status"), 'MISS ' . ($n + 1), "$k 200, stored");
	is(get("/$k/status?s=404"), 'HIT ' . ($n + 1), "$k 200 hit");

	like(get("/$k/uses?b=1&n=1"), qr/^BYPASS \d+$/, "$k bypassed, not stored");
	$n = first(get("/$k/uses"), "$k first use");
	is(get("/$k/uses"), 'MISS ' . ($n + 1), "$k second use, stored");
	is(get("/$k/uses"), 'HIT ' . ($n + 1), "$k third use");
	is(get("/$k/uses?b=1"), 'BYPASS ' . ($n + 2), "$k bypassed, stored");
	is(get("/$k/uses"), 'HIT ' . ($n + 2), "$k stored by the bypass");
}

sub first {
	my ($got, $name) = @_;
	like($got, qr/^MISS \d+$/, $name);
	return ($got =~ /(\d+)/)[0] // 0;
}

sub get {
	my ($uri) = @_;
	my $r = http_get($uri) // '';
	my ($status) = $r =~ /^X-Cache-Status: (.*?)\x0d$/m;
	my ($body) = $r =~ /\x0d\x0a\x0d\x0an:(\d+)/;
	return ($status // '-') . ' ' . ($body // 'none');
}

sub complete {
	my ($kind, $got) = @_;
	return $got =~ /\x0d\x0a\x0d\x0a$/ if $kind eq 'proxy';
	return $got =~ /\x01\x05\x00\x01\x00\x00\x00\x00$/ if $kind eq 'fastcgi';
	return $got =~ /^(\d+):/ && length $got >= length($1) + $1 + 2
		if $kind eq 'scgi';
	return length $got >= 4 && length $got >= 4 + unpack('xv', $got);
}

sub record {
	my ($type, $content) = @_;
	return pack('CCnnCx', 1, $type, 1, length $content, 0) . $content;
}

sub daemon {
	my ($kind, $port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	my $count = 0;

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		my $got = '';
		until (complete($kind, $got)) {
			last unless $client->sysread($got, 65536, length $got);
		}
		next unless complete($kind, $got);

		$count++;
		my $status = $got =~ /[?&]s=404/ ? '404 Not Found' : '200 OK';
		my $refuse = $got =~ /[?&]x=1/;
		my $head = ($kind eq 'proxy' ? 'HTTP/1.0 ' : 'Status: ')
			. "$status\r\nContent-Type: text/plain\r\n"
			. ($refuse ? "X-No-Store: 1\r\n" : '') . "\r\n";
		my $body = "n:$count\n";

		if ($kind eq 'fastcgi') {
			$head = record(6, $head);
			$body = record(6, $body) . record(6, '')
				. record(3, "\0" x 8);
		}

		if ($refuse) {
			print $client $head;
			select undef, undef, undef, 0.02;
			print $client $body;
		} else {
			print $client $head . $body;
		}

		close $client;
	}
}
