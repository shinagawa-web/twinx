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

my $t = Test::Nginx->new()->has(qw/http proxy cache rewrite/)
	->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    proxy_cache_path %%TESTDIR%%/cache keys_zone=one:1m;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /off/ {
            alias %%TESTDIR%%/;
        }

        location /on/ {
            alias %%TESTDIR%%/;
            sendfile on;
        }

        location /cached/off/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache one;
            proxy_cache_key off;
            proxy_cache_valid 200 1h;
        }

        location /cached/on/ {
            proxy_pass http://127.0.0.1:8081/;
            proxy_cache one;
            proxy_cache_key on;
            proxy_cache_valid 200 1h;
            sendfile on;
        }

        location /pid {
            return 200 $pid;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            root %%TESTDIR%%;
        }
    }
}

EOC

my ($dir, $mb) = ($t->testdir(), 1048576);
sparse('large.bin', 300 * $mb);
sparse('small.bin', 8 * $mb);

$t->run()->plan(32);

for my $mode ('off', 'on') {
	http_get("/cached/$mode/small.bin");

	for (["/$mode/large.bin", 300 * $mb], ["/cached/$mode/small.bin", 8 * $mb])
	{
		my ($uri, $size) = @$_;
		my $limit = $size / 4;
		my $middle = $size / 2;

		for ([[3, 12], [$middle - 5, $middle + 20]],
			[[0, 0], [$middle - 50000, $middle + 50000],
				[$size - 9, $size - 1]])
		{
			my @ranges = @$_;
			my $name = "$uri " . @ranges . ' ranges';
			my $spec = join ',', map { "$_->[0]-$_->[1]" } @ranges;

			my $before = rchar();
			my $r = request('GET', $uri, $spec);
			my $h = request('HEAD', $uri, $spec);
			cmp_ok(rchar() - $before, '<', $limit, "$name read");

			my $body = http_content($r);
			my ($length) = $r =~ /^Content-Length: (\d+)\x0d$/m;
			is($length, length($body), "$name length");
			ok($r =~ /^HTTP\/1.1 206 /
				&& $body eq parts($r, $size, @ranges), "$name parts");
			is(fields($h), fields($r), "$name HEAD");
		}
	}
}

sub request {
	my ($method, $uri, $spec) = @_;
	return http(join("\n", "$method $uri HTTP/1.0", 'Host: localhost',
		"Range: bytes=$spec", '', ''));
}

sub parts {
	my ($r, $size, @ranges) = @_;
	my ($boundary) = $r =~ /^Content-Type: .*boundary=(\w+)/m;
	my $body = '';
	for (@ranges) {
		my ($from, $to) = @$_;
		$body .= "\x0d\x0a--$boundary\x0d\x0a"
			. "Content-Type: text/plain\x0d\x0a"
			. "Content-Range: bytes $from-$to/$size\x0d\x0a\x0d\x0a"
			. bytes($size, $from, $to);
	}
	return "$body\x0d\x0a--$boundary--\x0d\x0a";
}

sub fields {
	my ($r) = @_;
	$r =~ s/\x0d\x0a\x0d\x0a.*//s;
	$r =~ s/^Date:.*?\x0a//m;
	$r =~ s/boundary=\w+/boundary=/;
	return $r;
}

sub known {
	my ($size) = @_;
	return (0 => 'the first bytes', $size / 2 - 5 => 'in the middle',
		$size - 9 => 'the end..');
}

sub bytes {
	my ($size, $from, $to) = @_;
	my %known = known($size);
	my $data = "\0" x ($to - $from + 1);
	for my $at (keys %known) {
		for my $i (0 .. length($known{$at}) - 1) {
			next if $at + $i < $from || $at + $i > $to;
			substr($data, $at + $i - $from, 1) = substr($known{$at}, $i, 1);
		}
	}
	return $data;
}

sub sparse {
	my ($name, $size) = @_;
	my %known = known($size);
	open my $f, '>', "$dir/$name" or die "Can't create $name: $!";
	binmode $f;
	for my $at (keys %known) {
		seek($f, $at, 0);
		print $f $known{$at};
	}
	close $f or die "Can't write $name: $!";
}

sub rchar {
	my $pid = http_content(http_get('/pid'));
	open my $f, '<', "/proc/$pid/io" or die "Can't open io of $pid: $!";
	return join('', <$f>) =~ /^rchar: (\d+)/m ? $1 : die 'no rchar';
}
