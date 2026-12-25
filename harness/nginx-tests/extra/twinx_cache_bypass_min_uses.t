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
my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi cache/)
	->plan(12);

my ($zones, $locations) = ('', '');
for my $i (0 .. 3) {
	my ($k, $port) = ($kinds[$i], 8081 + $i);
	my $to = ($k eq 'proxy' ? 'http://' : '') . "127.0.0.1:$port";
	$zones .= "    ${k}_cache_path %%TESTDIR%%/$k keys_zone=$k:1m;\n";
	$locations .= <<EOF;
        location /$k/ {
            ${k}_pass $to;
            ${k}_cache $k;
            ${k}_cache_key \$uri;
            ${k}_cache_valid 200 1m;
            ${k}_cache_min_uses 3;
            ${k}_cache_bypass \$arg_b;
            ${k}_no_cache \$arg_n;
        }
EOF
}

$t->write_file_expand('nginx.conf', <<EOF);

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$zones
    fastcgi_param REQUEST_URI \$request_uri;
    scgi_param SCGI 1;
    scgi_param REQUEST_URI \$request_uri;
    uwsgi_param REQUEST_URI \$request_uri;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        add_header X-C \$upstream_cache_status always;

$locations
    }
}

EOF

for my $i (0 .. 3) {
	$t->run_daemon(\&daemon, $kinds[$i], port(8081 + $i));
	$t->waitforsocket('127.0.0.1:' . port(8081 + $i));
}

$t->run();

for my $k (@kinds) {
	is(asked("/$k/a?b=1", ("/$k/a") x 2), 'BYPASS 1, HIT 1, HIT 1',
		"$k, stored when bypassed");
	is(asked("/$k/b?b=1&s=404", ("/$k/b") x 3),
		'BYPASS 1, MISS 2, MISS 3, HIT 3',
		"$k, bypassed and not valid is a use");
	is(asked("/$k/c?b=1&n=1", ("/$k/c") x 4),
		'BYPASS 1, MISS 2, MISS 3, MISS 4, HIT 4',
		"$k, bypassed and not to be stored is no use");
}

sub asked {
	return join ', ', map {
		my $r = http_get($_) // '';
		my ($status) = $r =~ /^X-C: (\w+)/m;
		my ($body) = $r =~ /\x0d\x0a\x0d\x0a(\d+)/;
		($status // '-') . ' ' . ($body // '-');
	} @_;
}

sub daemon {
	my ($kind, $port) = @_;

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
		next if eof $client;
		my $asked = request($kind, $client);
		my ($uri) = $asked =~ m{(/$kind/\w)} or next;
		my $status = $asked =~ /s=404/ ? '404 Not Found' : '200 OK';
		my $out = ($kind =~ /proxy|uwsgi/ ? 'HTTP/1.0' : 'Status:')
			. " $status\x0d\x0aContent-Type: text/plain\x0d\x0a\x0d\x0a"
			. ++$count{$uri};

		$out = pack('CCnnCx', 1, 6, 1, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, 1, 0, 0)
			. pack('CCnnCxNCx3', 1, 3, 1, 8, 0, 0, 0)
			if $kind eq 'fastcgi';

		print $client $out;
		close $client;
	}
}

sub request {
	my ($kind, $s) = @_;
	my $got = '';

	if ($kind eq 'proxy') {
		$got .= readn($s, 1) while $got !~ /\x0d\x0a\x0d\x0a$/ && !eof $s;

	} elsif ($kind eq 'fastcgi') {
		while (length(my $h = readn($s, 8)) == 8) {
			my (undef, $type, undef, $len, $pad) = unpack('CCnnC', $h);
			$got .= readn($s, $len + $pad);
			last if $type == 5 && $len == 0;
		}

	} elsif ($kind eq 'scgi') {
		my $len = '';
		$len .= readn($s, 1) while $len !~ /:/ && !eof $s;
		$got = readn($s, $len =~ s/://r + 1);

	} else {
		$got = readn($s, unpack('xv', readn($s, 4)));
	}

	return $got;
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	read $s, $buf, $n;
	return $buf;
}
