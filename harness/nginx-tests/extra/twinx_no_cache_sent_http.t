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
my %cases = (
	upstream => ['', '$sent_http_x_no_store'],
	plain => ['', '$sent_http_x_none'],
	added => ['add_header X-Added $arg_a;', '$sent_http_x_added'],
	mapped => ['add_header X-Added $arg_a;', '$refused'],
	hidden => ['HIDE X-No-Store;', '$sent_http_x_no_store'],
	raw => ['HIDE X-No-Store;', '$upstream_http_x_no_store'],
	raw_added => ['add_header X-Added 1;', '$upstream_http_x_added'],
	status => ['add_header X-Added 1;', '$sent_http_x_added'],
	always => ['add_header X-Added 1 always;', '$sent_http_x_added'],
	expires => ['expires 1h;', '$sent_http_expires'],
	type => ['', '$sent_http_content_type'],
);

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi scgi uwsgi cache map/)
	->plan(12 * @kinds);

my ($paths, $locations) = ('', '');

for my $i (0 .. $#kinds) {
	my $k = $kinds[$i];
	my $pass = ($k eq 'proxy' ? 'http://' : '') . '127.0.0.1:' . (8081 + $i);

	$paths .= "    ${k}_cache_path %%TESTDIR%%/$k keys_zone=$k:1m;\n";

	for my $case (sort keys %cases) {
		my ($extra, $condition) = @{$cases{$case}};
		$extra =~ s/HIDE/${k}_hide_header/;
		$extra .= " ${k}_param REQUEST_URI \$request_uri;"
			unless $k eq 'proxy';
		$locations .= <<EOF;
        location /$k/$case {
            ${k}_pass $pass;
            ${k}_cache $k;
            ${k}_cache_key \$uri;
            ${k}_cache_valid any 1m;
            ${k}_no_cache $condition;
            $extra
        }
EOF
	}
}

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

$paths
    map \$sent_http_x_added \$refused {
        default  0;
        yes      1;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

$locations
    }
}

EOF

$t->run_daemon(\&daemon, $kinds[$_], port(8081 + $_)) for 0 .. $#kinds;
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081 + $_)) for 0 .. $#kinds;

for my $k (@kinds) {
	is(stored("/$k/upstream?x=1"), 'no', "$k header of the upstream");
	is(stored("/$k/plain?x=1"), 'yes', "$k header not sent");
	is(stored("/$k/added?a=1"), 'no', "$k add_header");
	is(stored("/$k/added0?a=0"), 'yes', "$k add_header of 0");
	is(stored("/$k/mapped?a=yes"), 'no', "$k map of add_header");
	is(stored("/$k/hidden?x=1"), 'yes', "$k hidden header");
	is(stored("/$k/raw?x=1"), 'no', "$k hidden header, upstream_http");
	is(stored("/$k/raw_added"), 'yes', "$k add_header, upstream_http");
	is(stored("/$k/status?s=404"), 'yes', "$k add_header, 404");
	is(stored("/$k/always?s=404"), 'no', "$k add_header always, 404");
	is(stored("/$k/expires"), 'no', "$k expires");
	is(stored("/$k/type"), 'no', "$k content type");
}

sub stored {
	my ($uri) = @_;
	my ($first, $second) = map { body($uri) } 1 .. 2;
	return 'none' unless defined $first && defined $second;
	return $first == $second ? 'yes' : 'no';
}

sub body {
	my ($uri) = @_;
	my $r = http_get($uri) // '';
	return $r =~ /\x0d\x0a\x0d\x0an:(\d+)/ ? $1 : undef;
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
