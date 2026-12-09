use strict;
use warnings;
use Time::HiRes ();

my (%sock, %proc);
open(my $out, '>>', '/tmp/h3marks') or die;
sub mark { syswrite($out, sprintf("MARK %.3f pid=0 kernel %s\n", Time::HiRes::time() * 1000, $_[0])) }

until (-e '/tmp/h3stop') {
	my (%s, %p);
	if (open(my $f, '<', '/proc/net/udp')) {
		while (<$f>) {
			my @c = split;
			next unless @c > 12 && $c[2] eq '00000000:0000';
			my ($tx, $rx) = split /:/, $c[4];
			$s{$c[9]} = sprintf("port=%d rxq=%d drops=%d", hex((split /:/, $c[1])[1]), hex($rx), $c[12]);
		}
	}
	for my $d (glob('/proc/[0-9]*')) {
		open(my $f, '<', "$d/cmdline") or next;
		my $l = <$f>;
		next unless defined $l && $l =~ /nginx|twinx/ && $l !~ /perl|timeout|^sh/;
		$l =~ s/\0.*//s;
		my $st = '';
		if (open(my $g, '<', "$d/status")) { while (<$g>) { $st = "ppid=$1" if /^PPid:\s+(\d+)/ } }
		$p{substr($d, 6)} = "$l $st";
	}
	for (sort keys %s) { mark("socket:[$_] $s{$_}") if ($sock{$_} // '') ne $s{$_} }
	for (sort keys %sock) { mark("socket:[$_] GONE was $sock{$_}") unless exists $s{$_} }
	for (sort keys %p) { mark("process $_ $p{$_}") if ($proc{$_} // '') ne $p{$_} }
	for (sort keys %proc) { mark("process $_ GONE was $proc{$_}") unless exists $p{$_} }
	%sock = %s;
	%proc = %p;
	Time::HiRes::sleep(0.005);
}
