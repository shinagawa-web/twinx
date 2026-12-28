#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Uncompress::Gunzip; require IO::Compress::Gzip; };
plan(skip_all => "IO::Compress::Gzip or IO::Uncompress::Gunzip not found") if $@;

my $t = Test::Nginx->new()->has(qw/http gzip gunzip gzip_static/);

my ($x, $block) = (1, '');
for (1 .. 2000) {
	$x = ($x * 1103515245 + 12345) % 2**31;
	$block .= chr(97 + ($x >> 16) % 26);
}

my $lines = '';
for (1 .. 2500) {
	my @n = map { $x = ($x * 1103515245 + 12345) % 2**31; ($x >> 16) % 50 } 1 .. 2;
	$lines .= "item $n[0] of $n[1]\n";
}

my %files = (
	'rep.html' => $block x 10,
	'large.html' => join('', map { sprintf "%06d\n", $_ } 1 .. 20000),
	'lines.html' => $lines,
);

my @rows = (
	[ 'gzip_window', 'gzip on; gzip_window 512;', 'rep.html', 1 ],
	[ 'gzip_window', 'gzip on; gzip_window 32k;', 'rep.html', 1 ],
	[ 'gzip_hash', 'gzip on; gzip_hash 512;', 'rep.html', 1 ],
	[ 'gzip_hash', 'gzip on; gzip_hash 128k;', 'rep.html', 1 ],
	[ 'gzip_no_buffer', 'gzip on; gzip_no_buffer on;', 'rep.html', 1 ],
	[ 'postpone_gzipping', 'gzip on; postpone_gzipping 1k;', 'large.html', 1 ],
	[ 'postpone_gzipping', 'gzip on; postpone_gzipping 64k;', 'rep.html', 1 ],
	[ 'gunzip_buffers', 'gunzip on; gzip_static always; gunzip_buffers 2 1k;',
		'large.html', 0 ],
	[ 'gunzip_buffers', 'gunzip on; gzip_static always; gunzip_buffers 64 4k;',
		'large.html', 0 ],
	[ 'gzip_comp_level', 'gzip on; gzip_comp_level 1;', 'lines.html', 1 ],
	[ 'gzip_comp_level', 'gzip on; gzip_comp_level 9;', 'lines.html', 1 ],
);

my @sizes = (
	[ 0, 1 ],
	[ 1, 0 ],
	[ 2, 1 ],
	[ 3, 0 ],
);

my $locations = "        location /d/ { gzip on; }\n";
for my $n (0 .. $#rows) {
	$locations .= "        location /$n/ { $rows[$n][1] }\n";
}

$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        root %%TESTDIR%%;

$locations    }
}

END

my $d = $t->testdir();

for my $n ('d', 0 .. $#rows) {
	mkdir("$d/$n");
	for my $f (keys %files) {
		$t->write_file("$n/$f", $files{$f});
		my $gz;
		IO::Compress::Gzip::gzip(\$files{$f} => \$gz);
		$t->write_file("$n/$f.gz", $gz);
	}
}

$t->plan(@rows * 3 + @sizes + 1)->run();

my %gzipped;

for my $n ('d', 0 .. $#rows) {
	my ($name, $conf, $file, $gzip) = $n eq 'd'
		? ('defaults', 'gzip on;', 'rep.html', 1) : @{$rows[$n]};
	my $what = "$name, $conf $file";
	my $r = http("GET /$n/$file HTTP/1.1" . CRLF . "Host: localhost" . CRLF
		. "Connection: close" . CRLF
		. ($gzip ? "Accept-Encoding: gzip" . CRLF : "") . CRLF);
	my ($head) = $r =~ /^(.*?\x0d\x0a\x0d\x0a)/s;
	$head = '' unless defined $head;
	my $body = http_content($r);
	$body = '' unless defined $body;

	if ($gzip) {
		$gzipped{$n} = length $body;
		my $plain = '';
		IO::Uncompress::Gunzip::gunzip(\$body => \$plain) if length $body;
		next if $n eq 'd';
		like($head, qr/^HTTP\/1\.1 200 /, "$what, status");
		like($head, qr/\x0d\x0aContent-Encoding: gzip\x0d\x0a/,
			"$what, Content-Encoding");
		ok($plain eq $files{$file}, "$what, body");
	} else {
		like($head, qr/^HTTP\/1\.1 200 /, "$what, status");
		unlike($head, qr/\x0d\x0aContent-Encoding:/i,
			"$what, no Content-Encoding");
		ok($body eq $files{$file}, "$what, body");
	}
}

for my $s (@sizes) {
	my ($n, $larger) = @$s;
	my ($size, $default) = ($gzipped{$n}, $gzipped{d});
	my $what = "$rows[$n][0], $rows[$n][1] size $size, defaults $default";
	if ($larger) {
		ok($size > $default * 1.2, "$what, larger");
	} else {
		ok(abs($size - $default) <= $default * 0.1, "$what, about the same");
	}
}

my ($fast, $best) = @gzipped{$#rows - 1, $#rows};
ok($best > 0 && $best < $fast * 0.9,
	"gzip_comp_level, size $best at level 9, $fast at level 1, smaller");
