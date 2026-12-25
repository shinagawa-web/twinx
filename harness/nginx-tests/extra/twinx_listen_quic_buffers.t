#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;
use Socket qw/ SOCK_DGRAM SO_RCVBUF SO_SNDBUF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3/)->plan(9);

my $conf = <<'EOF';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_reject_handshake on;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% rcvbuf=48k sndbuf=40k;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        listen       127.0.0.1:%%PORT_8981_UDP%%;
        listen       127.0.0.1:%%PORT_8981_UDP%% quic rcvbuf=48k sndbuf=40k;
        listen       127.0.0.1:%%PORT_8982_UDP%% rcvbuf=48k sndbuf=40k;
        listen       127.0.0.1:%%PORT_8982_UDP%% quic rcvbuf=24k sndbuf=20k;
        server_name  localhost;
    }
}

EOF

$t->write_file_expand('nginx.conf', $conf);

port($_, socket => 1)->close() for 8980, 8981, 8982;

$t->run();

my ($tcp, $udp) = (default('tcp', Listen => 1), default('udp'));

is(sizes('tcp', 8980), '98304 81920', 'tcp sizes, tcp');
is(sizes('udp', 8980), $udp, 'tcp sizes, quic');
is(sizes('tcp', 8981), $tcp, 'quic sizes, tcp');
is(sizes('udp', 8981), '98304 81920', 'quic sizes, quic');
is(sizes('tcp', 8982), '98304 81920', 'both sizes, tcp');
is(sizes('udp', 8982), '49152 40960', 'both sizes, quic');

$conf =~ s/quic rcvbuf=48k sndbuf=40k/quic rcvbuf=64k sndbuf=56k/;
$conf =~ s/quic rcvbuf=24k sndbuf=20k/quic/;
$t->write_file_expand('nginx.conf', $conf);

kill 'HUP', $t->read_file('nginx.pid');

for (1 .. 50) {
	last if sizes('udp', 8981) eq '131072 114688';
	select undef, undef, undef, 0.1;
}

is(sizes('udp', 8981), '131072 114688', 'reload with other sizes, quic');
is(sizes('tcp', 8981), $tcp, 'reload with other sizes, tcp');
is(sizes('udp', 8982), '49152 40960', 'reload without sizes, quic');

sub default {
	my ($proto, @listen) = @_;
	my $s = IO::Socket::INET->new(Proto => $proto,
		LocalAddr => '127.0.0.1', @listen) or die "Can't bind: $!\n";
	return join ' ', map { $s->sockopt($_) } SO_RCVBUF, SO_SNDBUF;
}

sub sizes {
	my ($proto, $port) = @_;
	my ($number, $state) = $proto eq 'tcp' ? (6, 10) : (17, 7);
	$port = port($port, udp => 1);
	socket(my $nl, 16, SOCK_DGRAM, 4) or return 'no netlink';
	my $req = pack('CCCCL', 2, $number, 1 << 6, 0, 1 << $state)
		. "\0" x 48;
	send($nl, pack('LSSLL', 16 + length($req), 20, 0x301, 1, 0) . $req, 0)
		or return 'no answer';
	while (defined recv($nl, my $buf, 65536, 0)) {
		while (length($buf) >= 16) {
			my ($len, $type) = unpack('LS', $buf);
			return 'none' if $type != 20;
			my $body = substr($buf, 16, $len - 16);
			$buf = substr($buf, ($len + 3) & ~3);
			next if unpack('n', substr($body, 4, 2)) != $port;
			my $attrs = substr($body, 72);
			while (length($attrs) >= 4) {
				my ($size, $name) = unpack('SS', $attrs);
				return join ' ', (unpack 'L*',
					substr($attrs, 4, $size - 4))[1, 3]
					if $name == 7;
				$attrs = substr($attrs, ($size + 3) & ~3);
			}
		}
	}
	return 'none';
}
