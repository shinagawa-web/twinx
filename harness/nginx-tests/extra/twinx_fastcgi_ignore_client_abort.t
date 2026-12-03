#!/usr/bin/perl

# An extra test for twinx, not part of nginx-tests: fastcgi_ignore_client_abort
# of #750 (group B of #724, plan #736). A FastCGI responder written here
# answers a second after it has read the request. The client closes its
# connection before that: without fastcgi_ignore_client_abort nginx ends the
# request and the access log has 499; with it nginx keeps the request until
# the responder answers and the access log has 200.
# Checked against nginx 1.30.6.

###############################################################################

use warnings;
use strict;

use Test::More;

use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

###############################################################################

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http fastcgi/)->plan(3)
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    log_format  status  '$uri $status';

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /plain {
            fastcgi_pass 127.0.0.1:8081;
        }

        location /abort {
            fastcgi_pass 127.0.0.1:8081;
            access_log %%TESTDIR%%/abort.log status;
        }

        location /noabort {
            fastcgi_pass 127.0.0.1:8081;
            fastcgi_ignore_client_abort on;
            access_log %%TESTDIR%%/abort.log status;
        }
    }
}

EOF

$t->run_daemon(\&fastcgi_daemon, port(8081));
$t->run();

$t->waitforsocket('127.0.0.1:' . port(8081));

###############################################################################

# a client which waits gets the answer

like(http_get('/plain'), qr/ 200 .*slow answer\n$/s, 'slow answer');

# the client closes its connection before the responder answers

abort('/abort');
abort('/noabort');
select undef, undef, undef, 3;

my $log = $t->read_file('abort.log');
like($log, qr!^/abort 499$!m, 'no ignore client abort');
like($log, qr!^/noabort 200$!m, 'ignore client abort');

###############################################################################

sub abort {
	my ($uri) = @_;
	my $s = http(<<EOF, start => 1);
GET $uri HTTP/1.0
Host: localhost

EOF
	select undef, undef, undef, 0.3;
	close $s;
}

###############################################################################

# read the request records up to the empty stdin record, wait a second and
# answer; a connection nginx has closed meanwhile is left alone

sub fastcgi_daemon {
	my ($port) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalHost => '127.0.0.1',
		LocalPort => $port,
		Listen => 64,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $client = $server->accept()) {
		my $id = 1;

		while (1) {
			my $h = readn($client, 8);
			last unless defined $h;
			my ($type, $len, $pad);
			(undef, $type, $id, $len, $pad) = unpack('CCnnC', $h);
			last unless defined readn($client, $len + $pad);
			last if $type == 5 && $len == 0;
		}

		sleep 1;

		my $out = "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n"
			. "slow answer\n";

		print $client pack('CCnnCx', 1, 6, $id, length $out, 0) . $out
			. pack('CCnnCx', 1, 6, $id, 0, 0)
			. pack('CCnnCx', 1, 3, $id, 8, 0) . pack('NCx3', 0, 0);

		close $client;
	}
}

sub readn {
	my ($s, $n) = @_;
	my $buf = '';
	while (length $buf < $n) {
		my $got = $s->sysread($buf, $n - length $buf, length $buf);
		return undef unless $got;
	}
	return $buf;
}

###############################################################################
