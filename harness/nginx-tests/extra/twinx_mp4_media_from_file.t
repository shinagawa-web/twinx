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

my $t = Test::Nginx->new()->has(qw/http mp4 rewrite/)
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
            mp4;
        }

        location /on/ {
            alias %%TESTDIR%%/;
            mp4;
            sendfile on;
        }

        location /below/ {
            alias %%TESTDIR%%/;
            mp4;
            mp4_buffer_size 1k;
            mp4_max_buffer_size 2228;
        }

        location /equal/ {
            alias %%TESTDIR%%/;
            mp4;
            mp4_buffer_size 1k;
            mp4_max_buffer_size 2229;
        }

        location /pid {
            return 200 $pid;
        }
    }
}

EOF

my ($samples, $mb) = (300, 1048576);
my $ftyp = atom('ftyp', 'isom', pack('N', 0));
my $first = length($ftyp) + 8;
my $moov = moov();

my $path = $t->testdir() . '/v.mp4';
open my $f, '+>', $path or die "Can't create v.mp4: $!";
binmode $f;
print $f $ftyp, pack('N', 8 + $samples * $mb), 'mdat';
for my $n (0 .. $samples - 1) {
	seek($f, $first + $n * $mb, 0);
	print $f "sample $n";
}
seek($f, $first + $samples * $mb, 0);
print $f $moov;
close $f or die "Can't write v.mp4: $!";
my $mtime = (stat($path))[9];

my $cmov = atom('cmov', atom('dcom', 'zlib'),
	atom('cmvd', pack('N', 1000), "\0" x 100));
my $alone = $ftyp . atom('moov', $cmov) . atom('mdat', 'x' x 1000);
$t->write_file('cmov_alone.mp4', $alone);
open $f, '>', $t->testdir() . '/cmov_last.mp4'
	or die "Can't create cmov_last.mp4: $!";
binmode $f;
print $f $ftyp, pack('N', 8 + $samples * $mb), 'mdat';
seek($f, $first + $samples * $mb, 0);
print $f moov($cmov);
close $f or die "Can't write cmov_last.mp4: $!";

$t->try_run('no mp4')->plan(66);

for my $dir ('off', 'on') {
	for (['start=298', 298, 2], ['end=2', 0, 2], ['start=3&end=5', 3, 2]) {
		my ($args, $from, $count) = @$_;
		my $uri = "/$dir/v.mp4?$args";
		my $size = $count * $mb;

		my $r = request('GET', $uri);
		my $body = http_content($r);
		my $len = length($body);
		my $head = $len - $size;

		like($r, qr/^HTTP\/1.1 200 .*^Content-Length: $len\x0d$/ms,
			"$uri length");
		like($r, qr/^ETag: "@{[sprintf('%x-%x', $mtime, $len)]}"\x0d$/m,
			"$uri etag");
		is(substr($body, $head - 8, 8), pack('N', $size + 8) . 'mdat',
			"$uri head");
		ok(substr($body, $head) eq media($from, $count), "$uri media");

		my $h = request('HEAD', $uri);
		is(fields($h), fields($r), "$uri HEAD");

		for (["over the head's end", $head - 5, $head + 40000],
			['in the head', 3, $head - 9],
			['in the media', $head + $mb - 7, $head + $mb + 20])
		{
			my ($name, $a, $b) = @$_;
			my $p = request('GET', $uri, "Range: bytes=$a-$b");
			ok($p =~ /^HTTP\/1.1 206 /
				&& $p =~ /^Content-Range: bytes $a-$b\/$len\x0d$/m
				&& http_content($p) eq substr($body, $a, $b - $a + 1),
				"$uri range $name");
		}
	}

	for my $method ('GET', 'HEAD') {
		my $uri = "/$dir/v.mp4?start=1";
		my $pid = http_content(http_get('/pid'));
		my $before = rchar($pid);
		my $s = http("$method $uri HTTP/1.0\nHost: localhost\n\n",
			start => 1);
		$s->sysread(my $r, 1024);
		like($r, qr/^HTTP\/1.1 200 .*^Content-Length: 31\d{7}\x0d$/ms,
			"$uri $method large");
		select undef, undef, undef, 0.2;
		cmp_ok(rchar($pid) - $before, '<', 64 * $mb,
			"$uri $method large read");
		close $s;
	}
}

my $uri = 'v.mp4?start=298';
is(length($moov) - 8, 2229, 'moov size');
like(request('GET', "/below/$uri"), qr/^HTTP\/1.1 500 /,
	'moov over mp4_max_buffer_size refused');
my $r = request('GET', "/equal/$uri");
like($r, qr/^HTTP\/1.1 200 /, 'moov of mp4_max_buffer_size taken');
ok(substr(http_content($r), -2 * $mb) eq media(298, 2),
	'moov of mp4_max_buffer_size media');
my @large = grep { /moov atom is too large/ }
	split /\n/, $t->read_file('error.log');
like(join("\n", @large), qr/^[^\n]* \[error\] [^\n]*"\Q$path\E" mp4 moov atom is too large:2229, you may want to increase mp4_max_buffer_size, client: [^\n]* "GET \/below\/[^\n]*$/,
	'only the refused moov logged as too large');

is(http_content(request('GET', '/off/cmov_alone.mp4')), $alone,
	'compressed moov without arguments, whole file');
for my $name ('cmov_alone.mp4', 'cmov_last.mp4') {
	my $uri = "/off/$name?start=298";
	like(request('GET', $uri), qr/^HTTP\/1.1 500 /, "$uri refused");
	my $file = $t->testdir() . "/$name";
	like($t->read_file('error.log'), qr/ \[error\] [^\n]*: \*\d+ "\Q$file\E" mp4 compressed moov atom \(cmov\) is not supported, client: [^\n]* "GET \Q$uri\E HTTP/,
		"$uri logged");
}

sub request {
	my ($method, $uri, @fields) = @_;
	return http(join("\n", "$method $uri HTTP/1.0", 'Host: localhost',
		@fields, '', ''));
}

sub fields {
	my ($r) = @_;
	$r =~ s/\x0d\x0a\x0d\x0a.*//s;
	$r =~ s/^Date:.*?\x0a//m;
	return $r;
}

sub media {
	my ($from, $count) = @_;
	open my $f, '<', $path or die "Can't open: $!";
	binmode $f;
	seek($f, $first + $from * $mb, 0);
	read($f, my $data, $count * $mb);
	return $data;
}

sub rchar {
	my ($pid) = @_;
	open my $f, '<', "/proc/$pid/io" or die "Can't open io of $pid: $!";
	return join('', <$f>) =~ /^rchar: (\d+)/m ? $1 : die 'no rchar';
}

sub atom {
	my ($name, @data) = @_;
	my $data = join '', @data;
	return pack('N', 8 + length($data)) . $name . $data;
}

sub moov {
	my (@tail) = @_;
	my $time = $samples * 1000;
	my $stbl = atom('stbl',
		atom('stsd', pack('N4', 0, 1, 8, 0)),
		atom('stts', pack('N4', 0, 1, $samples, 10)),
		atom('stsc', pack('N5', 0, 1, 1, 2, 1)),
		atom('stsz', pack('N*', 0, 0, $samples, ($mb) x $samples)),
		atom('stco', pack('N*', 0, $samples / 2,
			map { $first + 2 * $_ * $mb } 0 .. $samples / 2 - 1)));
	my $mdhd = atom('mdhd', pack('N6', 0, 0, 0, 10, $samples * 10, 0));
	my $mdia = atom('mdia', $mdhd, atom('hdlr', "\0" x 25),
		atom('minf', atom('vmhd', "\0" x 12), $stbl));
	my $tkhd = atom('tkhd', pack('N21', (0) x 5, $time, (0) x 15));
	my $mvhd = atom('mvhd', pack('N25', 0, 0, 0, 1000, $time, (0) x 20));
	return atom('moov', $mvhd, atom('trak', $tkhd, $mdia), @tail);
}
