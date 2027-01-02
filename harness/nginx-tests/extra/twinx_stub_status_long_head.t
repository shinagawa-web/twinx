#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX ();

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my @uris = qw!/text /file.html /kept /fastcgi!;
my @sizes = (100, 900, 1500, 3000);

my $t = Test::Nginx->new()
	->has(qw/http rewrite proxy fastcgi stub_status upstream_keepalive/)
	->plan(@uris * @sizes + 4)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream kept {
        server 127.0.0.1:8081;
        keepalive 4;
    }

    upstream fastcgi {
        server 127.0.0.1:8082;
        keepalive 4;
    }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location = /status {
            stub_status;
        }

        location /text {
            return 200 ok;
        }

        location / {
        }

        location /kept {
            proxy_pass http://kept;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }

        location /fastcgi {
            fastcgi_pass fastcgi;
            fastcgi_keep_conn on;
            fastcgi_param ASKED "$uri HTTP/1.1";
        }
    }
}

EOF

$t->write_file('file.html', 'ok');
$t->run_daemon(\&daemon, port(8081), 0);
$t->run_daemon(\&daemon, port(8082), 1);
$t->run();
$t->waitforsocket('127.0.0.1:' . port($_)) for 8081, 8082;

for my $uri (@uris) {
	for my $size (@sizes) {
		my $s = connected();
		my $before = requests(asked($s, '/status'));
		my $ok = grep { asked($s, $uri, $size) =~ /^HTTP\/1.1 200 .*ok$/s }
			1 .. 10;
		my $after = requests(asked($s, '/status'));
		is("$ok " . ($after - $before), '10 11', "$uri, cookie of $size");
	}
}

for my $uri (qw!/kept /fastcgi!) {
	for my $size (100, 1500) {
		my ($s, $other) = (connected(), connected());
		asked($s, $uri, $size);
		request($s, "$uri/slow", $size);
		select undef, undef, undef, 0.5;
		like(asked($other, '/status'), qr/Reading: 0 Writing: 2 Waiting: 0/,
			"$uri, cookie of $size, while the server waits");
		answer($s);
	}
}

sub connected {
	return IO::Socket::INET->new('127.0.0.1:' . port(8080))
		|| die "Can't connect: $!\n";
}

sub request {
	my ($s, $uri, $size) = @_;
	my $cookie = $size ? 'Cookie: ' . 'c' x $size . "\x0d\x0a" : '';
	$s->syswrite("GET $uri HTTP/1.1\x0d\x0aHost: a\x0d\x0a$cookie\x0d\x0a");
}

sub answer {
	my ($s) = @_;
	my $r = '';
	while (IO::Select->new($s)->can_read(5)) {
		$s->sysread($r, 65536, length $r) or last;
		last if $r =~ /\x0d\x0a\x0d\x0a(?:ok|.*Waiting: \d+ \x0a)$/s;
	}
	return $r;
}

sub asked {
	my ($s) = @_;
	request(@_);
	return answer($s);
}

sub requests {
	my ($r) = @_;
	return $r =~ /^ \d+ \d+ (\d+) /m ? $1 : 0;
}

sub daemon {
	my ($port, $fastcgi) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 5,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';
	local $SIG{CHLD} = 'IGNORE';

	my $end = $fastcgi ? qr/\x01\x05\x00\x01\x00\x00\x00\x00\z/
		: qr/\x0d\x0a\x0d\x0a\z/;

	while (my $client = $server->accept()) {
		if (fork()) {
			close $client;
			next;
		}

		my $req = '';
		while ($client->sysread($req, 65536, length $req)) {
			next unless $req =~ $end;
			select undef, undef, undef, 1.5 if $req =~ m!/slow HTTP!;
			$req = '';

			my $out = "Content-Type: text/plain\x0d\x0a"
				. "Content-Length: 2\x0d\x0a\x0d\x0aok";
			$client->syswrite($fastcgi
				? pack('CCnnCx', 1, 6, 1, length $out, 0) . $out
					. pack('CCnnCx', 1, 3, 1, 8, 0) . pack('NCx3', 0, 0)
				: "HTTP/1.1 200 OK\x0d\x0a$out");
		}

		close $client;
		POSIX::_exit(0);
	}
}
