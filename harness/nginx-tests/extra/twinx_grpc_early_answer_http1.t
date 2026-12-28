#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use IO::Select;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 grpc/)->plan(8);

$t->write_file_expand('nginx.conf', <<'EOC');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            grpc_pass 127.0.0.1:8081;
        }
    }
}

EOC

$t->run_daemon(\&grpc_daemon, port(8081));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

for my $case ([ '/open', 5 ], [ '/large', 200000 ]) {
	my ($path, $size) = @$case;
	my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1:' . port(8080))
		or die "connect: $!\n";
	$s->syswrite("POST $path HTTP/1.1\r\nHost: localhost\r\n"
		. "Content-Length: 10\r\n\r\nfirst");

	my $got = answer($s, qr/\r\n\r\n.*a{$size}/s);
	like($got, qr!^HTTP/1.1 200 !, "$path head while the body goes on");
	is(($got =~ s/^.*?\r\n\r\n//sr) =~ tr/a//, $size,
		"$path data while the body goes on");

	$s->syswrite('other');
	$got = answer($s, qr/0\r\n\r\n$/);
	like($got, qr/got:firstother/, "$path rest of the body to the upstream");
	like($got, qr/\r\n0\r\n\r\n$/, "$path answer ended");
}

sub answer {
	my ($s, $until) = @_;
	my ($got, $end) = ('', time() + 3);
	while (time() < $end && $got !~ $until) {
		next unless IO::Select->new($s)->can_read(0.5);
		$s->sysread($got, 65536, length $got) or last;
	}
	return $got;
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, $sid) . $payload;
}

sub grpc_daemon {
	my ($port) = @_;
	my $server = IO::Socket::INET->new(Proto => 'tcp',
		LocalHost => '127.0.0.1', LocalPort => $port,
		Listen => 5, Reuse => 1) or die "listen: $!\n";
	local $SIG{PIPE} = 'IGNORE';
	while (my $client = $server->accept()) {
		$client->autoflush(1);
		$client->sysread(my $buf, 24) == 24 or next;
		my $c = Test::Nginx::HTTP2->new(1, socket => $client,
			pure => 1, preface => '');
		$c->raw_write(frame(0x4, 0, 0, ''));
		my $body = '';
		while (my $f = shift @{$c->read(wait => 8)}) {
			if ($f->{type} eq 'SETTINGS' && !($f->{flags} & 1)) {
				$c->raw_write(frame(0x4, 1, 0, ''));
			}
			if ($f->{type} eq 'HEADERS') {
				my $size = $f->{headers}{':path'} eq '/large'
					? 200000 : 5;
				$c->raw_write(frame(0x1, 0x4, $f->{sid}, "\x88"));
				while ($size > 0) {
					my $n = $size > 16384 ? 16384 : $size;
					$c->raw_write(frame(0x0, 0, $f->{sid},
						'a' x $n));
					$size -= $n;
				}
			}
			if ($f->{type} eq 'DATA') {
				$body .= $f->{data};
				$c->raw_write(frame(0x0, 1, $f->{sid},
					"got:$body")) if $f->{flags} & 1;
			}
		}
	}
}
