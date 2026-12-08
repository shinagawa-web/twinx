#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Socket qw/ PF_INET SOCK_STREAM pack_sockaddr_in inet_aton CRLF /;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $enabled = 0;
if (open(my $fh, '<', '/proc/sys/net/mptcp/enabled')) { $enabled = <$fh>; }
plan(skip_all => 'mptcp not enabled') unless int($enabled // 0) == 1;
plan(skip_all => 'no mptcp client') unless socket(my $probe, PF_INET, SOCK_STREAM, 262);

my $t = Test::Nginx->new()->has(qw/http/)->plan(4);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    server {
        listen       127.0.0.1:8080 multipath;
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 200 "ok\n";
        }
    }
}

END

$t->run();

sub syn_rx {
	open my $fh, '<', '/proc/net/netstat' or return 0;
	my @names;
	while (<$fh>) {
		next unless s/^MPTcpExt:\s*//;
		my @f = split;
		if (!@names) { @names = @f; next; }
		my %v; @v{@names} = @f;
		return $v{MPCapableSYNRX} // 0;
	}
	return 0;
}

sub mptcp_get {
	my ($port) = @_;
	socket(my $s, PF_INET, SOCK_STREAM, 262) or return '';
	connect($s, pack_sockaddr_in(port($port), inet_aton('127.0.0.1')))
		or return '';
	syswrite($s, "GET / HTTP/1.0" . CRLF . "Host: localhost" . CRLF . CRLF);
	my $r = '';
	local $SIG{ALRM} = sub { die "timeout\n" };
	eval {
		alarm(5);
		while (sysread($s, my $buf, 4096)) { $r .= $buf; }
		alarm(0);
	};
	alarm(0);
	close $s;
	return $r;
}

my $before = syn_rx();
like(mptcp_get(8081), qr/^HTTP\/1\.1 200 .*ok$/s, 'plain request');
is(syn_rx() - $before, 0, 'plain listen socket');

$before = syn_rx();
like(mptcp_get(8080), qr/^HTTP\/1\.1 200 .*ok$/s, 'multipath request');
is(syn_rx() - $before, 1, 'multipath listen socket');

