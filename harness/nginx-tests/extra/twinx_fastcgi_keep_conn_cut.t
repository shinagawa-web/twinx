#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;
use Socket qw/ SOL_SOCKET SO_LINGER /;
use Time::HiRes qw/ sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi/)->plan(8)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    fastcgi_keep_conn on;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /close/7 {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /reset/7 {
            fastcgi_pass 127.0.0.1:8082;
        }

        location /close/20000 {
            fastcgi_pass 127.0.0.1:8083;
        }

        location /reset/20000 {
            fastcgi_pass 127.0.0.1:8084;
        }
    }
}

EOF

$t->run_daemon(\&daemon, port(8081), 0, 7);
$t->run_daemon(\&daemon, port(8082), 1, 7);
$t->run_daemon(\&daemon, port(8083), 0, 20000);
$t->run_daemon(\&daemon, port(8084), 1, 20000);
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081 .. 8084;

cut_off('/close/7', 7);
cut_off('/reset/7', 7);
cut_off('/close/20000', 20000);
cut_off('/reset/20000', 20000);

sub cut_off {
	my ($uri, $len) = @_;

	my $r = http(<<EOF) // '';
GET $uri HTTP/1.1
Host: localhost
Connection: close

EOF

	my ($body) = $r =~ /^HTTP\/1.1 200 .*?\x0d\x0a\x0d\x0a(.*)/s;
	$body //= '';

	is($body =~ tr/p//, $len, "$uri all that came");
	unlike($body, qr/(?:^|\x0a)0\x0d\x0a\x0d\x0a\z/, "$uri no last chunk");
}

sub daemon {
	my ($port, $reset, $len) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $req = '';
		while ($req !~ /\x01\x05\x00\x01\x00\x00\x00\x00\z/) {
			last unless $client->sysread($req, 1024, length($req));
		}

		$client->syswrite(stdout("Content-Type: text/plain\x0d\x0a\x0d\x0a"));
		sleep(0.2);
		$client->syswrite(stdout('p' x $len));
		sleep(0.2);

		setsockopt($client, SOL_SOCKET, SO_LINGER, pack('ii', 1, 0))
			if $reset;
		close $client;
	}
}

sub stdout {
	my ($data) = @_;
	return pack('CCnnCx', 1, 6, 1, length($data), 0) . $data;
}
