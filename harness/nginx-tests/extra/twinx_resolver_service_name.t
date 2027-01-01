#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::Stream qw/ stream /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http proxy rewrite upstream_zone stream stream_upstream_zone/);

my %service = (
	plain => 'http',
	full => '_http._tcp',
	dot => 'server1.backend',
	underscore => '_http',
);
my %asked = (
	plain => '_http._tcp.plain.example.net',
	full => '_http._tcp.full.example.net',
	dot => 'server1.backend.dot.example.net',
	underscore => '__http._tcp.underscore.example.net',
);
my @names = qw/plain full dot underscore/;

my $upstreams = join "\n", map {
	"upstream $_ { zone %%ZONE%%_$_ 1m;"
	. " server $_.example.net service=$service{$_} resolve; }"
} @names;
my ($http, $tcp) = ($upstreams, $upstreams);
$http =~ s/%%ZONE%%/http/g;
$tcp =~ s/%%ZONE%%/stream/g;

my $port = 8082;
my $servers = join "\n", map {
	'server { listen 127.0.0.1:' . $port++ . "; proxy_pass $_; }"
} @names;

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    resolver 127.0.0.1:%%PORT_8981_UDP%% valid=1s ipv6=off;
    resolver_timeout 1s;

    $http

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            proxy_pass http://\$arg_u;
        }
    }

    server {
        listen       127.0.0.1:8081;
        return       200 "SEE-THIS";
    }
}

stream {
    %%TEST_GLOBALS_STREAM%%

    resolver 127.0.0.1:%%PORT_8981_UDP%% valid=1s ipv6=off;
    resolver_timeout 1s;

    $tcp

    $servers
}

EOF

$t->run_daemon(\&dns_daemon, port(8981), port(8081), $t);
$t->waitforfile($t->testdir . '/' . port(8981));
$t->try_run('no service in upstream server')->plan(8);

$port = 8082;

for my $name (@names) {
	my $to = '127.0.0.1:' . port($port++);

	like(again(sub { http_get("/?u=$name") }), qr/SEE-THIS$/,
		"http, service $service{$name}");
	like(again(sub { stream($to)->io("GET / HTTP/1.0\r\n\r\n") }),
		qr/SEE-THIS$/, "stream, service $service{$name}");
}

undef $t;

sub again {
	my ($get) = @_;
	my $r;

	for (1 .. 20) {
		$r = $get->();
		last if defined $r && $r =~ /SEE-THIS$/;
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
		my $name = join '.', @name;
		my $type = unpack('n', substr($data, $pos + 1, 2));
		my $rdata;

		if ($type == 33 && grep { $_ eq $name } values %asked) {
			$rdata = pack('n3', 1, 5, $to) . "\6target\0";

		} elsif ($type == 1 && $name eq 'target') {
			$rdata = "\x7f\0\0\1";
		}

		my $answer = defined $rdata
			? pack('n3Nn', 0xc00c, $type, 1, 60, length($rdata)) . $rdata
			: '';
		$socket->send(substr($data, 0, 2)
			. pack('n5', defined $rdata ? 0x8180 : 0x8183, 1,
				defined $rdata ? 1 : 0, 0, 0)
			. substr($data, 12, $pos + 5 - 12) . $answer);
	}
}
