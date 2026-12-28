#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx qw/ :DEFAULT http_content /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http mp4/);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            mp4;
            mp4_buffer_size 1k;
            mp4_max_buffer_size 1m;
        }
    }
}

EOF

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

sub stbl {
	my ($chunk, $tail) = @_;
	return atom('stbl', full('stsd', pack('N', 1) . atom('mp4v', "\0" x 8))
		. full('stts', pack('NNN', 1, 10, 1000))
		. full('stsc', pack('NNNN', 1, 1, 10, 1))
		. full('stsz', pack('NN', 0, 10) . pack('N', 100) x 10)
		. full('stco', pack('NN', 1, $chunk)) . $tail);
}

sub trak {
	my ($chunk, $stbl_tail, $mdia_tail) = @_;
	my $minf = atom('minf', $vmhd . $dinf . stbl($chunk, $stbl_tail));
	my $mdia = defined $mdia_tail
		? $hdlr . $minf . $mdhd . $mdia_tail
		: $mdhd . $hdlr . $minf;
	return atom('trak', $tkhd . atom('mdia', $mdia));
}

sub moov_first {
	my ($stbl_tail, $moov_tail) = @_;
	my $size = length(atom('moov', $mvhd . trak(0, $stbl_tail) . $moov_tail));
	my $chunk = length($ftyp) + $size + 8;
	return $ftyp . atom('moov', $mvhd . trak($chunk, $stbl_tail) . $moov_tail)
		. $mdat;
}

sub patch {
	my ($k) = @_;
	my $trak = trak(length($ftyp) + 8, '', "\0" x $k);
	my $pad = 2048 - 8 - length($mvhd) - 8 - length($trak);
	return $ftyp . $mdat
		. atom('moov', $mvhd . atom('free', "\0" x $pad) . $trak)
		. "\0" x (4 - $k);
}

my %files;
for my $k (1 .. 3) {
	$files{"stbl_$k.mp4"} = moov_first("\0" x $k, '');
	$files{"moov_$k.mp4"} = moov_first('', "\0" x $k);
	$files{"patch_$k.mp4"} = patch($k);
}

$t->write_file($_, $files{$_}) for keys %files;

my @queries = ('?start=1', '?start=1&end=2', '?end=1');

$t->plan(scalar(keys %files) * (@queries + 3))->run();

for my $name (sort keys %files) {
	for my $q (@queries) {
		like(http_get("/$name$q"), qr/^HTTP\/1\.1 500 /, "$name$q refused");
	}
	my $r = http_get("/$name");
	like($r, qr/^HTTP\/1\.1 200 /, "$name without arguments");
	is(length(http_content($r)), length($files{$name}),
		"$name without arguments, whole file");
}

$t->stop();

my $log = $t->read_file('error.log');
for my $name (sort keys %files) {
	like($log, qr/"[^"]*\Q$name\E" mp4 atom is truncated/,
		"$name truncated in the error log");
}

###############################################################################
