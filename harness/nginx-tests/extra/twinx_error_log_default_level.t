#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

use POSIX qw/ WNOHANG /;
use Test::Nginx::Stream qw/ stream /;

my $t = Test::Nginx->new()
	->has(qw/http rewrite stream stream_return mail imap/)->plan(20);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

error_log %%TESTDIR%%/main.log;
error_log %%TESTDIR%%/notice.log notice;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    error_log %%TESTDIR%%/http.log;
    rewrite_log on;

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        rewrite ^/r(.*)$ /none$1;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        error_log %%TESTDIR%%/server.log;
        rewrite ^/r(.*)$ /none$1;

        location / {
        }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / {
            error_log %%TESTDIR%%/location.log;
            rewrite ^/r(.*)$ /none$1 break;
        }

        location /notice {
            error_log %%TESTDIR%%/location_notice.log notice;
            rewrite ^/notice(.*)$ /none$1 break;
        }
    }
}

stream {
    error_log %%TESTDIR%%/stream.log;

    server {
        listen      127.0.0.1:8083;
        proxy_pass  127.0.0.1:8089;
    }
}

mail {
    error_log %%TESTDIR%%/mail.log;
    auth_http http://127.0.0.1:8089/;

    server {
        listen    127.0.0.1:8143;
        protocol  imap;
    }
}

END

$t->write_file_expand('none.conf', <<'END');

daemon off;
pid %%TESTDIR%%/none.pid;

events {
}

END

$t->run();

my $d = $t->testdir();

http_get("/r", socket => peer($_)) for 8080 .. 8082;
http_get('/notice', socket => peer(8082));
stream('127.0.0.1:' . port(8083))->read();

my $mail = peer(8143);
$mail->print("a login user pass\r\n");

for (['http', 'open() "'], ['server', 'open() "'], ['location', 'open() "'],
	['stream', 'connect() failed'], ['mail', 'failed (111: Connection refused)'])
{
	my ($name, $text) = @$_;
	ok(wait_line("$d/$name.log", qr/\[error\] .*\Q$text\E/), "$name error");
	unlike(slurp("$d/$name.log"), qr/\[(warn|notice|info|debug)\]/, "$name no lower level");
}

ok(wait_line("$d/location_notice.log", qr/\[notice\] /), 'location notice given');

my $master = $t->read_file('nginx.pid');
chomp $master;

kill 'USR2', $master;
ok(wait_line("$d/main.log", qr/\[crit\] $master#/), 'main crit');
kill 'HUP', $master;
ok(wait_line("$d/notice.log", qr/ reconfiguring$/m), 'notice level reload');

$t->stop();

like(slurp("$d/notice.log"), qr/\[notice\] $master#\d+: exit$/m, 'notice level exit');
like(slurp("$d/main.log"), qr/\[crit\]/, 'main kept');
unlike(slurp("$d/main.log"), qr/\[(warn|notice|info|debug)\]/, 'main no lower level');

my $pid = fork();
die "Unable to fork(): $!\n" unless defined $pid;

if ($pid == 0) {
	open STDERR, '>', '/dev/null';
	exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'none.conf', '-e', 'none.log')
		or POSIX::_exit(1);
}

ok(wait_line("$d/none.pid", qr/^$pid$/m), 'no error_log started');
select undef, undef, undef, 0.2;
kill 'USR2', $pid;
ok(wait_line("$d/none.log", qr/\[crit\] $pid#/), 'no error_log crit');
kill 'QUIT', $pid;

my $gone = 0;
for (1 .. 500) {
	last if $gone = waitpid($pid, WNOHANG);
	select undef, undef, undef, 0.01;
}

is($gone, $pid, 'no error_log stopped');
unlike(slurp("$d/none.log"), qr/\[(warn|notice|info|debug)\]/, 'no error_log no lower level');

sub peer {
	my ($port) = @_;
	return IO::Socket::INET->new(Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($port))
		|| die "Can't connect to nginx: $!\n";
}

sub slurp {
	my ($file) = @_;
	open my $fh, '<', $file or return '';
	local $/;
	my $text = <$fh>;
	close $fh;
	return $text;
}

sub wait_line {
	my ($file, $re) = @_;

	for (1 .. 500) {
		return 1 if slurp($file) =~ $re;
		select undef, undef, undef, 0.01;
	}

	return 0;
}
