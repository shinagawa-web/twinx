#!/usr/bin/perl

# Some nginx-tests files name subtests in the order of a Perl hash, which Perl
# randomizes on every run, for nginx as much as for twinx. The judge keys
# subtests by number and name, so these places iterate in sorted order instead,
# for both nginx and twinx, and nothing else in nginx-tests changes:
#
# - upstream_sticky.t's basic_tests() names "request to server N in URI" after
#   the keys of the backends' cookies (#997).

use warnings;
use strict;

my %orders = (
	'/nginx-tests/upstream_sticky.t' => [
		[ 'for my $key (keys(%$backend_cookies)) {', 'for my $key (sort keys(%$backend_cookies)) {' ],
	],
);

for my $file (sort keys %orders) {
	open(my $in, '<', $file) or die "$file: $!\n";
	my $text = do { local $/; <$in> };
	close $in;

	for my $order (@{$orders{$file}}) {
		my ($from, $to) = @$order;
		my $count = () = $text =~ /\Q$from\E/g;
		die "$file: expected \"$from\" once, found it $count times\n" unless $count == 1;
		$text =~ s/\Q$from\E/$to/;
	}

	open(my $out, '>', $file) or die "$file: $!\n";
	print $out $text;
	close $out;
}
