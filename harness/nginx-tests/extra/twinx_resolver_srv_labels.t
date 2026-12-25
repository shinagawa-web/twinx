#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite upstream_zone/);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8981_UDP%% valid=1s;
    resolver_timeout 1s;

    upstream usual {
        zone usual 1m;
        server usual.example.net service=http resolve;
    }

    upstream most {
        zone most 1m;
        server l127.example.net service=http resolve;
    }

    upstream over {
        zone over 1m;
        server l128.example.net service=http resolve;
    }

    upstream many {
        zone many 1m;
        server l200.example.net service=http resolve;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://$arg_u;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

END

$t->run_daemon(\&dns_daemon, port(8981), port(8081), $t);
$t->waitforfile($t->testdir . '/' . port(8981));
$t->try_run('no service in upstream server')->plan(4);

like(get('usual'), qr/SEE-THIS$/, 'compressed target');
like(get('most'), qr/SEE-THIS$/, 'target of 127 labels');
like(get('over'), qr/ 502 /, 'target of 128 labels');
like(get('many'), qr/ 502 /, 'target of 200 labels');

sub get {
	my ($upstream) = @_;
	my $r;

	for (1 .. 20) {
		$r = http_get("/?u=$upstream");
		last if $r =~ /SEE-THIS$/;
		select undef, undef, undef, 0.1;
	}

	return $r;
}

sub dns_daemon {
	my ($port, $to, $t) = @_;

	my $socket = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $!\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	while (1) {
		my $data;
		$socket->recv($data, 65536);
		next if length($data) < 17;

		my ($pos, @name) = (12);
		while (my $len = ord(substr($data, $pos, 1))) {
			push @name, substr($data, $pos + 1, $len);
			$pos += $len + 1;
		}
		my $type = unpack('n', substr($data, $pos + 1, 2));
		my $rdata;

		if ($type == 33) {
			my $target = $name[2] =~ /^l(\d+)$/
				? "\1a" x $1 . "\0"
				: "\6target" . pack('n', 0xc000 + 12 + length('_http._tcp.'));
			$rdata = pack('n3', 1, 5, $to) . $target;

		} elsif ($type == 1) {
			$rdata = "\x7f\0\0\1";
		}

		my $answer = defined $rdata
			? pack('n3Nn', 0xc00c, $type, 1, 60, length($rdata)) . $rdata
			: '';
		$socket->send(substr($data, 0, 2)
			. pack('n5', 0x8180, 1, defined $rdata ? 1 : 0, 0, 0)
			. substr($data, 12, $pos + 5 - 12) . $answer);
	}
}
