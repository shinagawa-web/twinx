#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: behaviour of nginx that
# nginx-tests does not check.
# Written in nginx-tests' style and checked against nginx 1.30.6.

# TERM after QUIT: a fast shutdown cuts a graceful one short, even while a
# request is still pending.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Select;
use IO::Socket::INET;
use POSIX qw/ WNOHANG /;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite/)->plan(3);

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

        location ~ ^/name/(.*)$ {
            resolver 127.0.0.1:%%PORT_8981_UDP%%;
            resolver_timeout 30s;
            proxy_pass http://$1:%%PORT_8081%%;
        }
    }
}

END

my $d = $t->testdir();

# A name server that never answers, so that a request stays pending.

my $dns = IO::Socket::INET->new(
	LocalAddr => '127.0.0.1',
	LocalPort => port(8981),
	Proto => 'udp'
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

###############################################################################

my $s = http_get('/name/a.example.net', start => 1);

ok(IO::Select->new($dns)->can_read(5), 'request, waits for the name');

kill 'QUIT', $pid;
select undef, undef, undef, 0.3;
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

###############################################################################
