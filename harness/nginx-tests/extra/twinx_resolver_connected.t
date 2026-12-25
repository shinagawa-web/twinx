#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/one/(.*)$ {
            resolver 127.0.0.1:%%PORT_8981_UDP%%;
            resolver_timeout 1s;
            proxy_pass http://$1:%%PORT_8082%%;
        }
        location ~ ^/two/(.*)$ {
            resolver 127.0.0.1:%%PORT_8982_UDP%% 127.0.0.1:%%PORT_8981_UDP%%;
            resolver_timeout 12s;
            proxy_read_timeout 20s;
            proxy_pass http://$1:%%PORT_8082%%;
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            return 200 "SEE-THIS";
        }
    }
}

END

$t->run_daemon(\&dns_daemon, port(8981), $t);
$t->run();
$t->waitforfile($t->testdir . '/' . port(8981));

like(http_get('/one/other.example.com'), qr/^HTTP\/1.1 502 /, 'answer from another address');
like(http_get('/one/a.example.com'), qr/SEE-THIS$/, 'answer from the server');
like(http_get('/two/b.example.com', timeout => 15), qr/SEE-THIS$/, 'first server has no listener');
like(http_get('/two/c.example.com', timeout => 15), qr/SEE-THIS$/, 'name after it');

sub dns_daemon {
	my ($port, $t) = @_;

	my $udp = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $!\n";

	my $other = IO::Socket::INET->new(
		LocalAddr => '127.0.0.9',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create socket: $!\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	while (1) {
		my $peer = $udp->recv(my $data, 65536);
		next unless $peer;

		my $a = unpack('n', substr($data, -4, 2)) == 1;
		my $answer = substr($data, 0, 2)
			. pack('n5', 0x8180, 1, $a ? 1 : 0, 0, 0)
			. substr($data, 12);
		$answer .= pack('n3Nn', 0xc00c, 1, 1, 60, 4) . "\x7f\0\0\1" if $a;

		my $from = $data =~ /\x05other/ ? $other : $udp;
		$from->send($answer, 0, $peer);
	}
}
