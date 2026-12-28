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

$ENV{TZ} = 'XYZ-9';

my $t = Test::Nginx->new()->has(qw/http browser autoindex mp4/);

my $msie8 = 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 5.1)';
my $msie6 = 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)';

my @browser = (
	[ 'defaults', '', 'Lynx/2.8.9', 'a=1 m=' ],
	[ 'defaults', '', $msie8, 'a=1 m=' ],
	[ 'modern_browser', 'modern_browser unlisted;', 'Lynx/2.8.9', 'a= m=1' ],
	[ 'modern_browser', 'modern_browser unlisted;', 'curl/8.0', 'a= m=1' ],
	[ 'ancient_browser', 'modern_browser unlisted; ancient_browser Lynx;',
		'Lynx/2.8.9', 'a=1 m=' ],
	[ 'ancient_browser', 'modern_browser unlisted; ancient_browser Lynx;',
		'curl/8.0', 'a= m=1' ],
	[ 'ancient_browser_value', 'ancient_browser Lynx; '
		. 'ancient_browser_value old;', 'Lynx/2.8.9', 'a=old m=' ],
	[ 'modern_browser', 'modern_browser msie 7.0;', $msie8, 'a= m=1' ],
	[ 'modern_browser', 'modern_browser msie 7.0;', $msie6, 'a=1 m=' ],
	[ 'modern_browser_value', 'modern_browser msie 7.0; '
		. 'modern_browser_value new;', $msie8, 'a= m=new' ],
	[ 'modern_browser_value', 'modern_browser msie 7.0; '
		. 'modern_browser_value new;', $msie6, 'a=1 m=' ],
);

my @autoindex = (
	[ 'defaults', '', '14-Nov-2023 22:13 +50000' ],
	[ 'autoindex_exact_size', 'autoindex_exact_size off;',
		'14-Nov-2023 22:13 +49K' ],
	[ 'autoindex_exact_size', 'autoindex_exact_size on;',
		'14-Nov-2023 22:13 +50000' ],
	[ 'autoindex_localtime', 'autoindex_localtime on;',
		'15-Nov-2023 07:13 +50000' ],
	[ 'autoindex_localtime', 'autoindex_localtime off;',
		'14-Nov-2023 22:13 +50000' ],
);

my $locations = '';
for my $n (0 .. $#browser) {
	$locations .= "        location /b$n/ { $browser[$n][1] "
		. "return 200 \"a=\$ancient_browser m=\$modern_browser\"; }\n";
}
for my $n (0 .. $#autoindex) {
	$locations .= "        location /a$n/ { alias %%TESTDIR%%/dir/; "
		. "autoindex on; $autoindex[$n][1] }\n";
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

$locations        location /mp4/ { alias %%TESTDIR%%/; mp4; }
    }
}

END

my $d = $t->testdir();
mkdir("$d/dir");
$t->write_file('dir/f.bin', 'x' x 50000);
utime(1700000000, 1700000000, "$d/dir/f.bin");

sub atom {
	my ($name, $data) = @_;
	return pack('N', 8 + length $data) . $name . $data;
}

sub full {
	my ($name, $data, $flags) = @_;
	return atom($name, pack('N', $flags // 0) . $data);
}

my $ftyp = atom('ftyp', 'isom' . pack('N', 512) . 'isommp41');
my $mvhd = full('mvhd', pack('NNNN', 0, 0, 1000, 10000)
	. pack('Nn', 0x10000, 0x100) . "\0" x 70 . pack('N', 2));
my $tkhd = full('tkhd', pack('NNNNN', 0, 0, 1, 0, 10000) . "\0" x 52
	. pack('NN', 320 << 16, 240 << 16), 3);
my $mdhd = full('mdhd', pack('NNNNnn', 0, 0, 1000, 10000, 0x55c4, 0));
my $hdlr = full('hdlr', "\0" x 4 . 'vide' . "\0" x 12 . "V\0");
my $vmhd = full('vmhd', "\0" x 8, 1);
my $dinf = atom('dinf', full('dref', pack('N', 1) . full('url ', '', 1)));
my $mdat = atom('mdat', join('', map { chr(65 + $_) x 100 } 0 .. 9));

sub duration {
	my ($atom, $ms) = @_;
	my $old = pack('N', 10000);
	$atom =~ s/\Q$old\E/pack('N', $ms)/e;
	return $atom;
}

sub co64_moov {
	my ($count, $stsc, @offsets) = @_;
	my $ms = $count * 1000;
	my $stbl = atom('stbl',
		full('stsd', pack('N', 1) . atom('mp4v', "\0" x 8))
		. full('stts', pack('NNN', 1, $count, 1000))
		. full('stsc', pack('N*', @$stsc / 3, @$stsc))
		. full('stsz', pack('NN', 0, $count) . pack('N', 100) x $count)
		. full('co64', pack('NQ>*', scalar @offsets, @offsets)));
	return atom('moov', duration($mvhd, $ms)
		. atom('trak', duration($tkhd, $ms)
			. atom('mdia', duration($mdhd, $ms) . $hdlr
				. atom('minf', $vmhd . $dinf . $stbl))));
}

sub co64_cut {
	my ($from, $to, $stsc, @starts) = @_;
	my $head = length($ftyp) + 8
		+ length(co64_moov($to - $from, $stsc, @starts));
	return $ftyp . co64_moov($to - $from, $stsc,
			map { $head + ($_ - $from) * 100 } @starts)
		. atom('mdat', substr($mdat, 8 + $from * 100, ($to - $from) * 100));
}

sub write_co64 {
	my ($t, $name, $gap) = @_;
	my $first = length($ftyp) + $gap + 8;
	open my $f, '>', $t->testdir() . "/$name" or die "Can't create $name: $!";
	binmode $f;
	print $f $ftyp, pack('N', 1) . 'free' . pack('Q>', $gap);
	seek($f, $first - 8, 0);
	print $f $mdat, co64_moov(10, [1, 2, 1],
		map { $first + $_ * 200 } 0 .. 4);
	close $f or die "Can't write $name: $!";
}

my %co64 = ('co64.mp4' => 1024, 'co64_4g.mp4' => 2 ** 32);
write_co64($t, $_, $co64{$_}) for keys %co64;

my @cuts = (
	['?start=3', 3, 10, [1, 1, 1, 2, 2, 1], 3, 4, 6, 8],
	['?end=7', 0, 7, [1, 2, 1, 4, 1, 1], 0, 2, 4, 6],
	['?start=3&end=7', 3, 7, [1, 1, 1, 2, 2, 1, 3, 1, 1], 3, 4, 6],
);

$t->plan(@browser * 2 + @autoindex * 2 + keys(%co64) * @cuts * 2)->run();

for my $n (0 .. $#browser) {
	my ($name, $conf, $ua, $body) = @{$browser[$n]};
	my $what = "$name, $conf User-Agent $ua";
	my $r = http("GET /b$n/ HTTP/1.0" . CRLF . "Host: localhost" . CRLF
		. "User-Agent: $ua" . CRLF . CRLF);
	like($r, qr/^HTTP\/1\.1 200 /, "$what, status");
	is(http_content($r), $body, "$what, body");
}

for my $n (0 .. $#autoindex) {
	my ($name, $conf, $line) = @{$autoindex[$n]};
	my $what = "$name, $conf";
	my $r = http("GET /a$n/ HTTP/1.0" . CRLF . "Host: localhost" . CRLF
		. CRLF);
	like($r, qr/^HTTP\/1\.1 200 /, "$what, status");
	like($r, qr/>f\.bin<\/a> +$line\x0d?\x0a/, "$what, f.bin line");
}

for my $name (sort keys %co64) {
	for (@cuts) {
		my ($q, @cut) = @$_;
		my $r = http_get("/mp4/$name$q");
		like($r, qr/^HTTP\/1\.1 200 /, "$name$q cut");
		is(unpack('H*', http_content($r)), unpack('H*', co64_cut(@cut)),
			"$name$q atoms, offsets and media");
	}
}
