#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

eval { require IO::Uncompress::Gunzip; };
plan(skip_all => "IO::Uncompress::Gunzip not found") if $@;

my $t = Test::Nginx->new()->has(qw/http gzip/)->plan(44)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format ratio "$arg_n $gzip_ratio";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        gzip on;
        access_log %%TESTDIR%%/ratio.log ratio;

        location / {
        }

        location /nine/ {
            alias %%TESTDIR%%/;
            gzip_comp_level 9;
        }

        location /opened/ {
            alias %%TESTDIR%%/;
            open_file_cache max=10;
        }
    }
}

EOF

my %size = ('small.html' => 20000, 'large.html' => 100000);
my %text = map { $_ => text(1, $size{$_}) } keys %size;
$t->write_file($_, $text{$_}) for keys %size;

$t->run();

my %sent;

for my $name ('small.html', 'large.html') {
	my %other = (
		'without Accept-Encoding' => ['GET', ''],
		'HEAD' => ['HEAD', 'Accept-Encoding: gzip' . CRLF],
		'Range' => ['GET', 'Range: bytes=5-24' . CRLF],
		'Range with Accept-Encoding' => ['GET',
			'Range: bytes=5-24' . CRLF . 'Accept-Encoding: gzip' . CRLF],
	);
	my %before = map { $_ => [ ask("/$name", @{$other{$_}}) ] } keys %other;

	my @got = map { [ gzipped("/$name?n=$name$_") ] } 1 .. 3;
	$sent{$name} = length $got[0][1];

	like($got[0][0], qr/^Content-Encoding: gzip\x0d?$/m, "$name, gzipped");
	ok(plain($got[0][1]) eq $text{$name}, "$name, content");
	is($got[$_][0], $got[0][0], "$name, headers again $_") for 1, 2;
	ok($got[$_][1] eq $got[0][1], "$name, bytes again $_") for 1, 2;

	for my $what (sort keys %other) {
		my @after = ask("/$name", @{$other{$what}});
		is($after[0], $before{$what}[0], "$name, $what, headers");
		ok($after[1] eq $before{$what}[1], "$name, $what, body");
	}

	my @nine = map { (gzipped("/nine/$name"))[1] } 1, 2;
	cmp_ok(length $nine[0], '<', $sent{$name}, "$name, gzip_comp_level 9");
	ok($nine[1] eq $nine[0], "$name, gzip_comp_level 9 again");
	ok((gzipped("/$name"))[1] eq $got[0][1], "$name, gzip_comp_level 1 after");

	gzipped("/opened/$name") for 1, 2;
	my $mtime = (stat $t->testdir() . "/$name")[9];

	my $text = text(2, $size{$name});
	$t->write_file($name, $text);
	utime($mtime, $mtime, $t->testdir() . "/$name");
	ok(plain((gzipped("/$name"))[1]) eq $text, "$name, rewritten in place");
	ok(plain((gzipped("/opened/$name"))[1]) eq $text,
		"$name, rewritten in place, open_file_cache");

	select undef, undef, undef, 0.05;
	gzipped("/$name") for 1, 2;

	$text = text(3, $size{$name});
	$t->write_file("$name.new", $text);
	rename($t->testdir() . "/$name.new", $t->testdir() . "/$name");
	ok(plain((gzipped("/$name"))[1]) eq $text, "$name, replaced");
}

$t->stop();

my %ratio = $t->read_file('ratio.log') =~ /^(\S+\d) (\S+)$/mg;

for my $name ('small.html', 'large.html') {
	my $ratio = $ratio{$name . 1};
	cmp_ok(abs($ratio - $size{$name} / $sent{$name}), '<', 0.011,
		"$name, gzip_ratio");
	is(join(' ', map { $ratio{$name . $_} } 2, 3), "$ratio $ratio",
		"$name, gzip_ratio again");
}

sub text {
	my ($x, $size) = @_;

	my $text = '';
	while (length $text < $size) {
		$x = ($x * 1103515245 + 12345) % 2**31;
		$text .= 'word' . ($x >> 16) % 500 . ' ';
	}
	return substr($text, 0, $size);
}

sub gzipped {
	my ($uri) = @_;
	return ask($uri, 'GET', 'Accept-Encoding: gzip' . CRLF);
}

sub ask {
	my ($uri, $method, $headers) = @_;

	my $got = http("$method $uri HTTP/1.1" . CRLF . 'Host: localhost' . CRLF
		. 'Connection: close' . CRLF . $headers . CRLF);
	my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $got, 2;

	if ($method ne 'HEAD' && $head =~ /^Transfer-Encoding: chunked/mi) {
		my $whole = '';
		while ($body =~ s/^([0-9a-f]+)\x0d\x0a//i && hex $1) {
			$whole .= substr($body, 0, hex $1, '');
			$body =~ s/^\x0d\x0a//;
		}
		$body = $whole;
	}

	$head =~ s/^Date: .*\x0d\x0a//m;
	return ($head, $body);
}

sub plain {
	my ($body) = @_;

	my $plain = '';
	IO::Uncompress::Gunzip::gunzip(\$body => \$plain);
	return $plain;
}
