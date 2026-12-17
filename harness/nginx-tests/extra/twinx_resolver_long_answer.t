#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(5);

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

        location /alive {
            return 200 "ALIVE";
        }
        location ~ ^/name/(.*)$ {
            resolver 127.0.0.1:%%PORT_8981_UDP%%;
            resolver_timeout 5s;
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

$t->run_daemon(\&dns_daemon, port(8981, udp => 1), $t);
$t->run();
$t->waitforfile($t->testdir . '/' . port(8981, udp => 1));

like(http_get('/name/h64l1.example.com'), qr/SEE-THIS$/, '64 pointers, 1-byte labels');
like(http_get('/name/h64l63.example.com'), qr/SEE-THIS$/, '64 pointers, 63-byte labels');
like(http_get('/name/h128l1.example.com'), qr/SEE-THIS$/, '128 pointers, 1-byte labels');
like(http_get('/name/h128l63.example.com'), qr/SEE-THIS$/, '128 pointers, 63-byte labels');
like(http_get('/alive'), qr/ALIVE$/, 'alive');

sub long_answer {
	my ($q, $hops, $label) = @_;

	my $msg = $q;
	my $run_at = length($msg);
	my $room = 0x3fff - $run_at - 64 - 2 * $hops;
	my $run = '';
	$run .= chr($label) . ('a' x $label) while length($run) + 1 + $label < $room;

	my $record = sub {
		my ($owner, $type, $rdata) = @_;
		return $owner . pack('nnNn', $type, 1, 60, length($rdata)) . $rdata;
	};
	my $ptr = sub { pack('n', 0xc000 | shift) };

	$msg .= $record->($run . "\0", 16, "\0");
	my $chain_at = length($msg) + 12;
	my $chain = $ptr->($run_at);
	$chain .= $ptr->($chain_at + 2 * ($_ - 1)) for 1 .. $hops - 2;
	my $last = $chain_at + length($chain) - 2;
	$msg .= $record->($ptr->($run_at), 65280, $chain);

	my $found = $record->($ptr->(12), 1, "\x7f\0\0\1");
	my $filler = $record->($ptr->($last), 65280, '');
	my $count = int((65535 - length($msg) - length($found)) / length($filler));
	$msg .= $filler x $count . $found;

	substr($msg, 2, 10, pack('n5', 0x8180, 1, 2 + $count + 1, 0, 0));
	return $msg;
}

sub question {
	my ($data) = @_;
	my ($pos, @name) = (12);

	while ($pos < length($data) && (my $len = ord(substr($data, $pos, 1)))) {
		push @name, lc(substr($data, $pos + 1, $len));
		$pos += $len + 1;
	}

	my $type = $pos + 3 <= length($data) ? unpack('n', substr($data, $pos + 1, 2)) : 0;
	return (join('.', @name), $type, substr($data, 0, $pos + 5));
}

sub dns_daemon {
	my ($port, $t) = @_;

	my $udp = IO::Socket::INET->new(
		LocalAddr => '127.0.0.1',
		LocalPort => $port,
		Proto => 'udp'
	)
		or die "Can't create listening socket: $!\n";

	my $tcp = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	open my $fh, '>', $t->testdir() . '/' . $port;
	close $fh;

	local $SIG{PIPE} = 'IGNORE';

	my $sel = IO::Select->new($udp, $tcp);

	while (my @ready = $sel->can_read) {
		for my $s (@ready) {
			if ($s == $udp) {
				my $data;
				$udp->recv($data, 65536);
				my ($name, $type, $q) = question($data);
				my $flags = $type == 1 && $name =~ /^h\d+l\d+\./ ? 0x8380 : 0x8180;
				$udp->send(substr($q, 0, 2) . pack('n5', $flags, 1, 0, 0, 0)
					. substr($q, 12));
				next;
			}

			my $client = $tcp->accept() or next;
			my ($len, $data) = ('', '');
			$client->read($len, 2) == 2 or next;
			$client->read($data, unpack('n', $len));
			my ($name, $type, $q) = question($data);
			my $answer = $name =~ /^h(\d+)l(\d+)\./
				? long_answer($q, $1, $2)
				: substr($q, 0, 2) . pack('n5', 0x8180, 1, 0, 0, 0) . substr($q, 12);
			print $client pack('n', length($answer)) . $answer;
			close $client;
		}
	}
}
