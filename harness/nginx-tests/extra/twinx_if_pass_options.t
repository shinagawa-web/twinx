#!/usr/bin/perl

use warnings;
use strict;

use Test::More;
use IO::Select;
use IO::Socket::INET;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy fastcgi rewrite/)->plan(18);

my %pass = (
	proxy => 'proxy_pass http://127.0.0.1:8081;',
	fastcgi => 'fastcgi_pass 127.0.0.1:8081;',
);

my $locations = '';

for (['fastcgi', 'proxy'], ['proxy', 'fastcgi']) {
	my ($outer, $inner) = @$_;
	for my $set ('fastcgi', 'proxy') {
		$locations .= <<"END";
        location /${outer}_$inner/$set {
            $pass{$outer}
            ${set}_request_buffering off;
            ${set}_ignore_client_abort on;
            if (\$arg_f) {
                $pass{$inner}
            }
        }
END
	}
}

$t->write_file_expand('nginx.conf', <<"EOF");

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        fastcgi_param REQUEST_METHOD \$request_method;

$locations
    }
}

EOF

my $log = $t->testdir() . '/seen.log';

$t->run_daemon(\&upstream, port(8081), $log);
$t->run();
$t->waitforsocket('127.0.0.1:' . port(8081));

for my $pair ('fastcgi_proxy', 'proxy_fastcgi') {
	my ($outer, $inner) = split /_/, $pair;
	for my $set ('fastcgi', 'proxy') {
		for (["/$pair/$set", $outer], ["/$pair/$set?f=1", $inner]) {
			my ($uri, $used) = @$_;
			my $on = $used eq $set;
			is(body($log, $uri), $used . ($on ? ' streamed' : ' buffered'),
				"body $uri");
			is(leave($log, $uri), $used . ($on ? ' held' : ' closed'),
				"client leaves $uri");
		}
	}
}

is(body($log, '/fastcgi_proxy/fastcgi?f=1', 1), 'proxy buffered',
	'chunked body to proxy');
is(body($log, '/proxy_fastcgi/fastcgi?f=1', 1), 'fastcgi streamed',
	'chunked body to fastcgi');

sub body {
	my ($log, $uri, $chunked) = @_;

	unlink $log;
	my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080)) or return 'none';
	my $length = $chunked ? 'Transfer-Encoding: chunked' : 'Content-Length: 10';
	print $s "POST $uri HTTP/1.1\r\nHost: localhost\r\n"
		. "Connection: close\r\n$length\r\n\r\n"
		. ($chunked ? "5\r\n12345\r\n" : '12345');
	select undef, undef, undef, 0.5;
	print $s $chunked ? "5\r\n67890\r\n0\r\n\r\n" : '67890';
	return seen($log);
}

sub leave {
	my ($log, $uri) = @_;

	unlink $log;
	my $s = IO::Socket::INET->new('127.0.0.1:' . port(8080)) or return 'none';
	print $s "GET $uri HTTP/1.1\r\nHost: localhost\r\n\r\n";
	select undef, undef, undef, 0.3;
	close $s;
	return seen($log);
}

sub seen {
	my ($log) = @_;

	for (1 .. 100) {
		last if -s $log;
		select undef, undef, undef, 0.05;
	}
	open my $h, '<', $log or return 'none';
	return scalar <$h>;
}

sub upstream {
	my ($port, $log) = @_;

	my $server = IO::Socket::INET->new(
		Proto => 'tcp',
		LocalAddr => "127.0.0.1:$port",
		Listen => 16,
		Reuse => 1
	)
		or die "Can't create listening socket: $!\n";

	local $SIG{PIPE} = 'IGNORE';

	while (my $c = $server->accept()) {
		$c->sysread(my $b, 4096) or next;
		my $select = IO::Select->new($c);
		my $kind = $b =~ /^\x01/ ? 'fastcgi' : 'proxy';
		my $how;

		if ($b =~ /POST/) {
			$how = 'buffered';
			while ($b !~ /67890/) {
				$how = 'streamed' unless $select->can_read(0.2);
				$c->sysread($b, 4096, length $b) or last;
			}

		} else {
			print $c "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npart"
				if $kind eq 'proxy';
			$how = $select->can_read(1) ? 'closed' : 'held';
		}

		open my $h, '>', "$log.new" or die "Can't open $log: $!\n";
		print $h "$kind $how";
		close $h;
		rename "$log.new", $log;
		close $c;
	}
}
