#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX qw/ WNOHANG /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(7);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/signal.log notice;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location ~ ^/name/(.*)$ {
            resolver 127.0.0.1:%%PORT_8981_UDP%%;
            resolver_timeout 30s;
            proxy_pass http://$1:%%PORT_8081%%;
        }

        location /part {
            proxy_pass http://127.0.0.1:8081;
            proxy_buffering off;
        }
    }
}

END

my $d = $t->testdir();

my $dns = IO::Socket::INET->new(
	LocalAddr => '127.0.0.1',
	LocalPort => port(8981),
	Proto => 'udp'
)
	or die "Can't create listening socket: $!\n";

my $backend = IO::Socket::INET->new(
	LocalAddr => '127.0.0.1',
	LocalPort => port(8081),
	Proto => 'tcp',
	Listen => 5,
	Reuse => 1
)
	or die "Can't create listening socket: $!\n";

my $pid = fork();
die "Unable to fork(): $!\n" unless defined $pid;

if ($pid == 0) {
	exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'nginx.conf',
		'-e', 'error.log')
		or POSIX::_exit(1);
}

$t->waitforfile("$d/nginx.pid", $pid);
$t->waitforsocket('127.0.0.1:' . port(8080));

my $s = http_get('/name/a.example.net', start => 1);

ok(IO::Select->new($dns)->can_read(5), 'request, waits for the name');

my $p = http_get('/part', start => 1);
my $c = IO::Select->new($backend)->can_read(5) && $backend->accept();
ok($c, 'request, waits for the backend');

my $log = "$d/signal.log";

kill 'QUIT', $pid;
ok(wait_line($log, qr/: gracefully shutting down$/m), 'SIGQUIT, worker shuts down');

print $c "HTTP/1.0 200 OK\r\nContent-Length: 10\r\n\r\npart" if $c;
like(read_until($p, qr/part$/), qr/part$/, 'SIGQUIT, worker still answers');
is(waitpid($pid, WNOHANG), 0, 'SIGQUIT, master waits for the worker');

kill 'TERM', $pid;

my $exited;
for (1 .. 50) {
	$exited = waitpid($pid, WNOHANG) == $pid;
	last if $exited;
	select undef, undef, undef, 0.1;
}

if (!$exited) {
	kill 'KILL', $pid;
	waitpid($pid, 0);
}

ok($exited, 'SIGQUIT then SIGTERM, the master exits at once');
ok(!-e "$d/nginx.pid", 'SIGQUIT then SIGTERM, pid file removed');

sub wait_line {
	my ($file, $re) = @_;

	for (1 .. 500) {
		open my $fh, '<', $file or die "Can't open $file: $!\n";
		local $/;
		return 1 if <$fh> =~ $re;
		select undef, undef, undef, 0.01;
	}

	return 0;
}

sub read_until {
	my ($s, $re) = @_;
	my $text = '';

	while ($text !~ $re && IO::Select->new($s)->can_read(5)) {
		sysread($s, $text, 4096, length $text) or last;
	}

	return $text;
}
