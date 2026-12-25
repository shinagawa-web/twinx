#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use IO::Socket::INET;
use POSIX ();
use Socket;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $path = '/var/log/nginx/access.log';

plan(skip_all => "$path is not a link to /dev/stdout")
	unless (readlink($path) // '') eq '/dev/stdout';

my $t = Test::Nginx->new()->has(qw/http/)->plan(8);

my $conf = <<'END';

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    client_body_temp_path  %%TESTDIR%%/client_body_temp;
    proxy_temp_path        %%TESTDIR%%/proxy_temp;
    fastcgi_temp_path      %%TESTDIR%%/fastcgi_temp;
    uwsgi_temp_path        %%TESTDIR%%/uwsgi_temp;
    scgi_temp_path         %%TESTDIR%%/scgi_temp;
    # http

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location / {
            return 204;
        }
        location /own {
            access_log %%TESTDIR%%/own.log;
            return 204;
        }
        location /off {
            access_log off;
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;
        access_log   off;

        location / {
            return 204;
        }
    }
}

END

$t->write_file_expand('nginx.conf', $conf);

open my $out, '>&', \*STDOUT or die "Can't dup STDOUT: $!\n";
open STDOUT, '>>', $t->testdir() . '/default.log' or die "open: $!\n";
$t->run();
open STDOUT, '>&', $out or die "Can't restore STDOUT: $!\n";

http_get('/default');
http_get('/own');
http_get('/off');
http_get('/server-off', socket => IO::Socket::INET->new(
	PeerAddr => '127.0.0.1:' . port(8081)));

$t->stop();

my $log = $t->read_file('default.log');

like($log, qr!^127\.0\.0\.1 - - \[[^]]+\] "GET /default HTTP/1\.0" 204 0 "-" "-"$!m,
	'combined in the default file');
unlike($log, qr!/own!, 'location with its own log');
like($t->read_file('own.log'), qr!/own!, 'own log');
unlike($log, qr!/off!, 'location with access_log off');
unlike($log, qr!/server-off!, 'server with access_log off');

my ($status, $err) = tested($t, $conf);

isnt($status, 0, 'default file cannot be opened');
like($err, qr!\[emerg\] (\d+#\d+: )?\Qopen() "$path" failed (6: No such device or address)\E$!m,
	'error of the default file');

$conf =~ s/# http/access_log off;/;
($status) = tested($t, $conf);

is($status, 0, 'default file not opened with access_log off in http');

sub tested {
	my ($t, $conf) = @_;
	my $d = $t->testdir();

	$t->write_file_expand('test.conf', $conf);

	socketpair(my $one, my $two, AF_UNIX, SOCK_STREAM, PF_UNSPEC)
		or die "socketpair: $!\n";

	my $pid = fork();
	die "Unable to fork(): $!\n" unless defined $pid;

	if ($pid == 0) {
		open STDOUT, '>&', $one;
		open STDERR, '>', "$d/test.err";
		exec($Test::Nginx::NGINX, '-p', "$d/", '-c', 'test.conf',
			'-e', 'error.log', '-t')
			or POSIX::_exit(1);
	}

	waitpid($pid, 0);

	return ($? >> 8, $t->read_file('test.err'));
}
