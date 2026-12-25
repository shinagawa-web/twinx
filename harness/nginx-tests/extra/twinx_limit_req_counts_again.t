#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http limit_req/)->plan(2);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;
worker_processes 4;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    limit_req_zone  $server_name$uri  zone=tight:1m  rate=10r/m;
    limit_req_zone  $server_name$uri  zone=loose:1m  rate=1000000r/s;
    limit_req_log_level  info;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /first {
            limit_req  zone=tight  burst=200  nodelay;
            limit_req  zone=loose  burst=1000  nodelay;
        }

        location /last {
            limit_req  zone=loose  burst=1000  nodelay;
            limit_req  zone=tight  burst=200  nodelay;
        }
    }
}

END

$t->write_file('first', 'ok');
$t->write_file('last', 'ok');
$t->run();

is(passed($t, '/first', 16, 12) + passed($t, '/first', 1, 100), 201,
	'tight zone listed first');
is(passed($t, '/last', 16, 12) + passed($t, '/last', 1, 100), 201,
	'tight zone listed last');

sub passed {
	my ($t, $uri, $connections, $requests) = @_;
	my (@pids, @results);

	pipe(my $wait, my $start) or die "pipe: $!";

	for (1 .. $connections) {
		pipe(my $result, my $out) or die "pipe: $!";
		my $pid = fork();
		die "fork: $!" unless defined $pid;

		if ($pid == 0) {
			close $start;
			my $s = IO::Socket::INET->new(
				PeerAddr => '127.0.0.1:' . port(8080)
			);
			my $count = 0;
			sysread($wait, my $go, 1);
			for (1 .. $requests) {
				last unless $s;
				$s->syswrite("GET $uri HTTP/1.1\nHost: localhost\n\n");
				my $status = read_status($s);
				last unless defined $status;
				$count++ if $status == 200;
			}
			syswrite($out, "$count\n");
			close $out;
			require POSIX;
			POSIX::_exit(0);
		}

		close $out;
		push @pids, $pid;
		push @results, $result;
	}

	close $wait;
	select undef, undef, undef, 0.3;
	close $start;

	my $total = 0;
	$total += readline($_) || 0 for @results;
	waitpid($_, 0) for @pids;
	return $total;
}

sub read_status {
	my ($s) = @_;
	my $data = '';
	until ($data =~ /\x0d\x0a\x0d\x0a/) {
		sysread($s, $data, 4096, length $data) or return;
	}
	my ($head, $body) = split /\x0d\x0a\x0d\x0a/, $data, 2;
	my ($length) = $head =~ /Content-Length: (\d+)/i;
	while (length $body < $length) {
		sysread($s, $body, 4096, length $body) or return;
	}
	return $head =~ m!^HTTP/1.1 (\d+)! ? $1 : undef;
}
