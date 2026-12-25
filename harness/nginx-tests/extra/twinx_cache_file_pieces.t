#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Digest::MD5;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/PID/clear_refs') unless -w "/proc/$$/clear_refs";

my $t = Test::Nginx->new()->has(qw/http proxy cache/)->plan(9)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;
worker_processes 1;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path  %%TESTDIR%%/cache  levels=1:2  keys_zone=NAME:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_cache NAME;
            proxy_cache_valid any 1m;
            add_header X-C $upstream_cache_status always;
            add_header X-Pid $pid always;
        }
    }
}

EOC

my ($pieces, $size) = (960, 65536);

$t->run_daemon(\&http_daemon, port(8081));
$t->run()->waitforsocket('127.0.0.1:' . port(8081));

my $sum = Digest::MD5->new();
$sum->add(piece($_)) for 1 .. $pieces;
my $whole = $sum->hexdigest();

my ($pid) = http_get('/small') =~ /X-Pid: (\d+)/;

open my $refs, '>', "/proc/$pid/clear_refs" or die "clear_refs: $!\n";
print $refs '5';
close $refs;

my $before = peak($pid);
my ($head, $len, $md5) = fetch('/big');
my $grown = peak($pid) - $before;

like($head, qr/X-C: MISS/, 'first request');
is($len, $pieces * $size, 'first length');
is($md5, $whole, 'first bytes');
cmp_ok($grown, '<', 20 * 1024, 'memory of the worker');

($head, $len, $md5) = fetch('/big');
like($head, qr/X-C: HIT/, 'second request');
is($len, $pieces * $size, 'second length');
is($md5, $whole, 'second bytes');

fetch('/cut');
($head) = fetch('/cut');
like($head, qr/X-C: MISS/, 'cut answer not stored');

select undef, undef, undef, 0.2;
my $dir = $t->testdir();
is(scalar(grep { -f } glob("$dir/cache/*/*/*")), 2, 'files of whole answers');

sub peak {
	my ($pid) = @_;
	open my $f, '<', "/proc/$pid/status" or die "status: $!\n";
	my ($kb) = map { /^VmHWM:\s+(\d+)/ ? $1 : () } <$f>;
	return $kb;
}

sub piece {
	my ($n) = @_;
	return substr(sprintf('%07d ', $n) x ($size / 8), 0, $size);
}

sub fetch {
	my ($uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect to nginx: $!\n";
	$s->syswrite("GET $uri HTTP/1.0\r\nHost: localhost\r\n\r\n");

	my ($head, $len, $sum) = ('', 0, Digest::MD5->new());
	local $SIG{ALRM} = sub { die "timeout\n" };
	alarm(30);
	while ($head !~ /\r\n\r\n/) {
		$s->sysread($head, 4096, length($head)) or last;
	}
	$head =~ s/\r\n\r\n(.*)//s and do { $len = length($1); $sum->add($1) };
	while ($s->sysread(my $buf, 65536)) {
		$len += length($buf);
		$sum->add($buf);
	}
	alarm(0);
	return ($head, $len, $sum->hexdigest());
}

sub http_daemon {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		$client->autoflush(1);
		$client->sysread(my $request, 4096) or next;
		my ($uri) = $request =~ m!^GET (\S+)! or next;
		my $n = $uri eq '/small' ? 1 : $pieces;
		print $client "HTTP/1.1 200 OK\r\nConnection: close\r\n"
			. 'Content-Length: ' . $n * $size . "\r\n\r\n";
		$n /= 2 if $uri eq '/cut';
		print $client piece($_) for 1 .. $n;
		$client->close();
	}
}
