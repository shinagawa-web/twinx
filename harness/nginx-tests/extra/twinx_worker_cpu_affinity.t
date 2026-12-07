#!/usr/bin/perl

# twinx-stage: 10

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# worker_cpu_affinity binds each worker process to the CPUs of its mask, or
# with "auto" to the n-th CPU of the mask, and logs each CPU at notice level.
# The CPUs a worker may run on are read from /proc/<pid>/status; the workers
# are the master's children. The masks use the first two CPUs this test may
# run on, so that a container limited to some CPUs can still be bound.

###############################################################################

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc') unless -e "/proc/$$/status";

my @cpus = allowed($$);
plan(skip_all => 'fewer than 2 CPUs') if @cpus < 2;
my ($c0, $c1) = @cpus[0, 1];

my $t = Test::Nginx->new()->has(qw/http/)->plan(6);

my $m0 = mask($c0);
my $m1 = mask($c1);
my $m01 = mask($c0, $c1);

conf("$m0 $m1");
$t->run();

my @w = workers(2);
is(scalar @w, 2, 'masks, two workers');
is(join(' ', map { join(',', allowed($_)) } @w), "$c0 $c1",
	'masks, each worker bound to the CPU of its mask');

my $log = $t->read_file('error.log');
like($log, qr/\[notice\] \d+#\d+: sched_setaffinity\(\): using cpu #$c0$/m,
	'masks, notice for the first CPU');
like($log, qr/\[notice\] \d+#\d+: sched_setaffinity\(\): using cpu #$c1$/m,
	'masks, notice for the second CPU');

$t->stop();

conf("auto $m01");
$t->run();

@w = workers(2);
is(scalar @w, 2, 'auto, two workers');
is(join(' ', map { join(',', allowed($_)) } @w), "$c0 $c1",
	'auto, worker n bound to the n-th CPU of the mask');

$t->stop();

###############################################################################

sub conf {
	my ($masks) = @_;

	$t->write_file_expand('nginx.conf', <<"END");

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;
worker_cpu_affinity $masks;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 204;
        }
    }
}

END
}

# A mask with the given CPUs set, CPU 0 last.
sub mask {
	my %set = map { $_ => 1 } @_;
	my $max = (sort { $b <=> $a } @_)[0];
	return join('', map { $set{$_} ? '1' : '0' } reverse 0 .. $max);
}

# The CPUs a process may run on, from Cpus_allowed_list ("0-2,5").
sub allowed {
	my ($pid) = @_;
	open my $fh, '<', "/proc/$pid/status" or return ();
	my ($list) = map { /^Cpus_allowed_list:\s*(\S+)/ ? $1 : () } <$fh>;
	return () unless defined $list;
	return map { /^(\d+)-(\d+)$/ ? ($1 .. $2) : ($_) } split /,/, $list;
}

# The master's children, in the order they started (by start time, then pid),
# once each of them is bound to one CPU or after 5 seconds.
sub workers {
	my ($n) = @_;
	my $master = $t->read_file('nginx.pid');
	chomp $master;

	my @w;
	for (1 .. 50) {
		@w = ();
		for my $stat (glob '/proc/[0-9]*/stat') {
			open my $fh, '<', $stat or next;
			my $line = <$fh>;
			next unless defined $line
				&& $line =~ /\) \S+ (\d+)(?: \S+){17} (\d+)/;
			my ($ppid, $start) = ($1, $2);
			next unless $ppid == $master;
			my ($pid) = $stat =~ m!/proc/(\d+)/!;
			push @w, [$pid, $start];
		}
		last if @w == $n && !grep { my @c = allowed($_->[0]); @c != 1 } @w;
		select undef, undef, undef, 0.1;
	}

	return map { $_->[0] } sort { $a->[1] <=> $b->[1] || $a->[0] <=> $b->[0] } @w;
}

###############################################################################
