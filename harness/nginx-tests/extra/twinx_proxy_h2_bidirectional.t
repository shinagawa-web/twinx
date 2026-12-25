#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP2;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v2 proxy/)->plan(6);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        http2        on;
        server_name  localhost;

        location / {
            proxy_pass http://127.0.0.1:8081;
            proxy_http_version 2;
            proxy_request_buffering off;
        }
    }
}

EOF

$t->run_daemon(\&h2_daemon, port(8081));
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

my $s = Test::Nginx::HTTP2->new();
my $sid = $s->new_stream({ method => 'POST', path => '/', body_more => 1 });
$s->h2_body('one', { body_more => 1 });

my $frames = $s->read(all => [{ sid => $sid, length => 6 }], wait => 2);
my ($head) = grep { $_->{type} eq 'HEADERS' } @$frames;
is($head->{headers}{':status'}, 200, 'head while the request is open');
is(data($frames), 're:one', 'first message while the request is open');

$s->h2_body('two', { body_more => 1 });
$frames = $s->read(all => [{ sid => $sid, length => 6 }], wait => 2);
is(data($frames), 're:two', 'second message while the request is open');
ok(!(grep { $_->{flags} & 1 } @$frames), 'answer still open');

$s->h2_body('end');
$frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 2);
is(data($frames), 're:end', 'last message');
ok((grep { $_->{flags} & 1 } @$frames), 'answer ended');

sub data {
	my ($frames) = @_;
	return join '', map { $_->{data} }
		grep { $_->{type} eq 'DATA' } @$frames;
}

sub frame {
	my ($type, $flags, $sid, $payload) = @_;
	return substr(pack('N', length $payload), 1)
		. pack('CCN', $type, $flags, $sid) . $payload;
}

sub h2_daemon {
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
		while (my $f = shift @{$c->read(wait => 8)}) {
			if ($f->{type} eq 'SETTINGS' && !($f->{flags} & 1)) {
				$c->raw_write(frame(0x4, 1, 0, ''));
			}
			if ($f->{type} eq 'HEADERS') {
				$c->raw_write(frame(0x1, 0x4, $f->{sid}, "\x88"));
			}
			if ($f->{type} eq 'DATA') {
				$c->raw_write(frame(0x0, $f->{flags} & 1,
					$f->{sid}, 're:' . $f->{data}));
			}
		}
	}
}
