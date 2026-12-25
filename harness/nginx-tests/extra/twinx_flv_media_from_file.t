#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/PID/io') unless -r '/proc/self/io';

my $t = Test::Nginx->new()->has(qw/http flv rewrite/)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /off/ {
            alias %%TESTDIR%%/;
            flv;
        }

        location /on/ {
            alias %%TESTDIR%%/;
            flv;
            sendfile on;
        }

        location /pid {
            return 200 $pid;
        }
    }
}

EOF

my $mb = 1048576;
my $size = 300 * $mb;
my $flv = "FLV\x01\x05\0\0\0\x09\0\0\0\0";
my $small = join '', map { sprintf "%07d\n", $_ } 1 .. 20000;

$t->write_file('v.flv', $small);
my $mtime = (stat($t->testdir() . '/v.flv'))[9];

open my $f, '>', $t->testdir() . '/large.flv' or die "Can't create: $!";
truncate($f, $size) or die "Can't truncate: $!";
close $f;

$t->try_run('no flv')->plan(14);

for my $dir ('off', 'on') {
	my $uri = "/$dir/v.flv?start=1003";
	my $body = $flv . substr($small, 1003);
	my $len = length($body);

	my $r = request('GET', $uri);
	like($r, qr/^HTTP\/1.1 200 .*^Content-Length: $len\x0d$/ms,
		"$uri length");
	like($r, qr/^ETag: "@{[sprintf('%x-%x', $mtime, $len)]}"\x0d$/m,
		"$uri etag");
	ok(http_content($r) eq $body, "$uri body");

	is(request('HEAD', $uri) =~ s/^Date:.*?\x0a//mr,
		$r =~ s/(\x0d\x0a\x0d\x0a).*/$1/sr =~ s/^Date:.*?\x0a//mr,
		"$uri HEAD");

	my $p = request('GET', $uri, 'Range: bytes=5-40000');
	ok($p =~ /^HTTP\/1.1 206 /
		&& $p =~ /^Content-Range: bytes 5-40000\/$len\x0d$/m
		&& http_content($p) eq substr($body, 5, 39996),
		"$uri range over the header's end");

	$uri = "/$dir/large.flv?start=1";
	$len = $size - 1 + length($flv);

	for my $method ('GET', 'HEAD') {
		my $pid = http_content(http_get('/pid'));
		my $before = rchar($pid);
		my $s = http("$method $uri HTTP/1.0\nHost: localhost\n\n",
			start => 1);
		$s->sysread(my $h, 1024);
		select undef, undef, undef, 0.2;
		my $read = rchar($pid) - $before;
		ok($h =~ /^HTTP\/1.1 200 .*^Content-Length: $len\x0d$/ms
			&& $read < 64 * $mb, "$uri $method read")
			or diag("read $read");
		close $s;
	}
}

sub request {
	my ($method, $uri, @fields) = @_;
	return http(join("\n", "$method $uri HTTP/1.0", 'Host: localhost',
		@fields, '', ''));
}

sub rchar {
	my ($pid) = @_;
	open my $f, '<', "/proc/$pid/io" or die "Can't open io of $pid: $!";
	return join('', <$f>) =~ /^rchar: (\d+)/m ? $1 : die 'no rchar';
}
