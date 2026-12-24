#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use Time::HiRes qw/ time sleep /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy mirror rewrite/)->plan(13);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

worker_shutdown_timeout 3s;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 200 ok;
        }

        location /body {
            proxy_pass http://127.0.0.1:8080/;
        }

        location /mirrored {
            mirror /mirror;
            proxy_pass http://127.0.0.1:8080/;
        }

        location = /mirror {
            internal;
            proxy_pass http://127.0.0.1:8081;
        }

        location /linger {
            lingering_close always;
            return 200 ok;
        }
    }
}

EOF

my $backend = IO::Socket::INET->new(
	Proto => 'tcp',
	LocalHost => '127.0.0.1',
	LocalPort => port(8081),
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

$t->run();

$SIG{PIPE} = 'IGNORE';

my $post = "POST /body HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n";

my $s = kept();
syswrite($s, $post . '12345');
reload($t, 'body');
syswrite($s, '67890');
like(answer($s), qr/ 200 .*ok$/s, 'body of a second request');

$s = kept();
syswrite($s, "GET / HTTP/1.1\r\nHost: loc");
reload($t, 'header');
syswrite($s, "alhost\r\n\r\n");
like(answer($s), qr/ 200 .*ok$/s, 'header of a second request');

$s = connected();
syswrite($s, "GET /mirrored HTTP/1.1\r\nHost: localhost\r\n\r\n");
my $m = IO::Select->new($backend)->can_read(5) && $backend->accept();
answer($s);
reload($t, 'mirror');
ok($m && $m->sysread(my $asked, 4096)
	&& !IO::Select->new($m)->can_read(0.1), 'mirror subrequest');
$m->close() if $m;

$s = connected();
syswrite($s, "POST / HTTP/1.1\r\nHost: localhost\r\n"
	. "Content-Length: 300\r\n\r\n" . 'x' x 100);
answer($s);
reload($t, 'discard');
ok(writes($s), 'body being discarded');

$s = connected();
syswrite($s, "GET /linger HTTP/1.1\r\nHost: localhost\r\n"
	. "Connection: close\r\n\r\n");
answer($s);
reload($t, 'linger');
ok(writes($s), 'lingering close');
$s->close();

$s = kept();
syswrite($s, $post . '12345');
my $from = time();
reload($t, 'timeout');
IO::Select->new($s)->can_read(8);
my $took = time() - $from;
ok($took > 2 && $took < 7, 'worker_shutdown_timeout')
	or diag("closed after $took s");

like(http_get('/'), qr/ 200 .*ok$/s, 'new worker');

sub connected {
	my $s = IO::Socket::INET->new(
		Proto => 'tcp',
		PeerAddr => '127.0.0.1:' . port(8080)
	)
		or die "Can't connect to nginx: $!\n";
	return $s;
}

sub kept {
	my $s = connected();
	syswrite($s, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
	answer($s);
	return $s;
}

sub answer {
	my ($s) = @_;
	my $got = '';
	while ($got !~ /\x0d\x0a\x0d\x0aok$/ && IO::Select->new($s)->can_read(5)) {
		sysread($s, $got, 4096, length $got) or last;
	}
	return $got;
}

sub reload {
	my ($t, $name) = @_;
	my $idle = kept();
	sleep 0.1;
	kill 'HUP', $t->read_file('nginx.pid');
	my $closed = IO::Select->new($idle)->can_read(2)
		&& !sysread($idle, my $buf, 1);
	ok($closed, "$name, idle connection closed");
	sleep 0.2;
}

sub writes {
	my ($s) = @_;
	return 2 == grep { sleep 0.1; syswrite($s, 'y' x 100) } 1 .. 2;
}
