#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/stream stream_upstream_zone/)
	->has(qw/stream_upstream_least_conn stream_upstream_hash/)
	->has(qw/stream_upstream_random/)->plan(10);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;
worker_processes 2;

events {
}

stream {
    %%TEST_GLOBALS_STREAM%%

    upstream single {
        zone single 64k;
        server 127.0.0.1:8091 max_conns=1;
    }

    upstream turns {
        zone turns 64k;
        server 127.0.0.1:8091 max_conns=1;
        server 127.0.0.1:8092 max_conns=1;
    }

    upstream least {
        zone least 64k;
        least_conn;
        server 127.0.0.1:8091 max_conns=1;
        server 127.0.0.1:8092 max_conns=1;
    }

    upstream hashed {
        zone hashed 64k;
        hash $remote_addr;
        server 127.0.0.1:8091 max_conns=1;
        server 127.0.0.1:8092 max_conns=1;
    }

    upstream chance {
        zone chance 64k;
        random;
        server 127.0.0.1:8091 max_conns=1;
        server 127.0.0.1:8092 max_conns=1;
    }

    server {
        listen     127.0.0.1:8081;
        proxy_pass single;
    }

    server {
        listen     127.0.0.1:8082;
        proxy_pass turns;
    }

    server {
        listen     127.0.0.1:8083;
        proxy_pass least;
    }

    server {
        listen     127.0.0.1:8084;
        proxy_pass hashed;
    }

    server {
        listen     127.0.0.1:8085;
        proxy_pass chance;
    }
}

EOF

my @backends = map {
	IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => '127.0.0.1:' . port($_),
		Listen => 128,
		Reuse => 1
	)
		or die "Can't listen: $!\n";
} (8091, 8092);

$t->run();

my @names = ('single', 'round robin', 'least_conn', 'hash', 'random');

for my $n (0 .. $#names) {
	my ($most, $served) = (0, 0);

	for (1 .. 40) {
		for (1 .. 100) {
			my @seen = burst(8081 + $n, 16, @backends);
			($most) = sort { $b <=> $a } $most, @seen;
			next unless grep { $_ } @seen;
			$served++;
			last;
		}
		continue {
			select undef, undef, undef, 0.01;
		}
	}

	is($most, 1, "$names[$n] - one connection at once");
	is($served, 40, "$names[$n] - server free again");
}

sub burst {
	my ($port, $count, @backends) = @_;

	my @clients = map {
		IO::Socket::INET->new(
			Proto => 'tcp',
			PeerAddr => '127.0.0.1:' . port($port),
			Blocking => 0
		)
			or die "Can't connect to nginx: $!\n";
	} (1 .. $count);

	my $select = IO::Select->new(@clients, @backends);
	my %seen = map { $_ => 0 } @backends;
	my @held;
	my $refused = 0;

	while ($refused + @held < $count) {
		my @ready = $select->can_read(5) or last;
		for my $s (@ready) {
			if (exists $seen{$s}) {
				push @held, scalar $s->accept();
				$seen{$s}++;
				next;
			}
			$select->remove($s);
			$refused++;
		}
	}

	$select->remove(@backends);
	close $_ for @held;
	while ($select->count()) {
		my @ready = $select->can_read(5) or last;
		$select->remove(@ready);
	}

	return map { $seen{$_} } @backends;
}
