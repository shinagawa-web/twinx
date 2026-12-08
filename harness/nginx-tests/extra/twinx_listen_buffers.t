#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ SOCK_DGRAM /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

plan(skip_all => 'no /proc/net/tcp') unless -r '/proc/net/tcp';

my $t = Test::Nginx->new()->has(qw/http/)->plan(5);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 rcvbuf=64k sndbuf=32k;
        listen       127.0.0.1:8081 rcvbuf=8k;
        server_name  localhost;

        location / {
            return 200 "ok\n";
        }
    }

    server {
        listen       127.0.0.1:8082 sndbuf=48k;
        server_name  localhost;

        location / {
            return 200 "ok\n";
        }
    }
}

END

$t->run();

my %tcp = sockets();

is(bufs($tcp{port(8080)}), '131072 65536', 'http rcvbuf sndbuf');
is(($tcp{port(8081)} // {})->{rcvbuf}, 16384, 'http rcvbuf alone');
is(($tcp{port(8082)} // {})->{sndbuf}, 98304, 'http sndbuf alone');
like(http_get('/'), qr/200 OK.*ok\n\z/s, 'http rcvbuf sndbuf answer');
like(http_get('/', PeerAddr => '127.0.0.1:' . port(8082)), qr/200 OK.*ok\n\z/s,
	'http sndbuf answer');

sub bufs {
	my ($s) = @_;
	return 'none' unless $s;
	return "$s->{rcvbuf} $s->{sndbuf}";
}

sub sockets {
	my %found;
	socket(my $nl, 16, SOCK_DGRAM, 4) or return;
	my $req = pack('CCCCL', 2, 6, 1 << 6, 0, 0xffffffff) . "\0" x 48;
	my $msg = pack('LSSLL', 16 + length($req), 20, 0x301, 1, 0) . $req;
	send($nl, $msg, 0) or return;
	my $done = 0;
	while (!$done) {
		my $buf;
		last unless defined recv($nl, $buf, 65536, 0);
		last unless length $buf;
		while (length($buf) >= 16) {
			my ($len, $type) = unpack('LS', $buf);
			last if $len < 16;
			my $body = substr($buf, 16, $len - 16);
			$buf = substr($buf, ($len + 3) & ~3);
			if ($type == 3 || $type == 2) { $done = 1; last; }
			next unless $type == 20 && length($body) >= 72;
			my ($sport) = unpack('n', substr($body, 4, 2));
			my %s;
			my $attrs = substr($body, 72);
			while (length($attrs) >= 4) {
				my ($alen, $atype) = unpack('SS', $attrs);
				last if $alen < 4;
				if ($atype == 7) {
					my @m = unpack('L*', substr($attrs, 4, $alen - 4));
					@s{qw/rcvbuf sndbuf/} = @m[1, 3];
				}
				$attrs = substr($attrs, ($alen + 3) & ~3);
			}
			$found{$sport} = \%s;
		}
	}
	close $nl;
	return %found;
}
