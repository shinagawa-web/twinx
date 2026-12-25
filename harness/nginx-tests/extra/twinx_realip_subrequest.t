#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()
	->has(qw/http realip auth_request ssi mirror proxy rewrite/)->plan(7);

$t->write_file_expand('nginx.conf', <<'END');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    default_type text/html;
    real_ip_header X-Real-IP;

    log_format addr "$remote_addr $realip_remote_addr $realip_remote_port";

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        set_real_ip_from 127.0.0.1;

        location /auth {
            auth_request /check;
            auth_request_set $seen "$remote_addr $realip_remote_addr $realip_remote_port";
            add_header X-Seen $seen;
        }

        location /check { return 204; }

        location /ssi { ssi on; }

        location /shown { return 200 "$remote_addr $realip_remote_addr $realip_remote_port"; }

        location /mirror { mirror /copy; }

        location /copy {
            log_subrequest on;
            access_log %%TESTDIR%%/server.log addr;
            return 204;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location /auth {
            auth_request /check;
            auth_request_set $seen "$remote_addr $realip_remote_addr $realip_remote_port";
            add_header X-Seen $seen;
        }

        location /check {
            set_real_ip_from 127.0.0.1;
            proxy_pass http://127.0.0.1:8082/;
        }

        location /ssi { ssi on; }

        location /shown {
            set_real_ip_from 127.0.0.1;
            proxy_pass http://127.0.0.1:8082/;
            proxy_set_header X-Seen "$remote_addr $realip_remote_addr $realip_remote_port";
        }

        location /mirror { mirror /copy; }

        location /copy {
            set_real_ip_from 127.0.0.1;
            log_subrequest on;
            access_log %%TESTDIR%%/location.log addr;
            proxy_pass http://127.0.0.1:8082/;
        }

        location /nested { ssi on; }

        location /inner.html {
            ssi on;
            set_real_ip_from 127.0.0.1;
        }

        location /last { return 200 "$remote_addr $realip_remote_addr $realip_remote_port"; }
    }

    server {
        listen       127.0.0.1:8082;
        server_name  localhost;

        location / { return 200 $http_x_seen; }
    }
}

END

$t->write_file('auth', '');
$t->write_file('mirror', '');
$t->write_file('ssi', 'X-Seen: <!--#include virtual="/shown" -->');
$t->write_file('nested', '<!--#include virtual="/inner.html" -->');
$t->write_file('inner.html', 'X-Seen: <!--#include virtual="/last" -->');

$t->run();

my $expected = '192.0.2.1 127.0.0.1 port';

is(seen(8080, '/auth'), $expected, 'auth_request');
is(seen(8080, '/ssi'), $expected, 'ssi');
is(seen(8081, '/auth'), $expected, 'auth_request, set in its location');
is(seen(8081, '/ssi'), $expected, 'ssi, set in its location');
is(seen(8081, '/nested'), $expected, 'nested, set in the location above');

my @ports = map { (get($_, '/mirror'))[1] } (8080, 8081);

$t->stop();

is($t->read_file('server.log'), "192.0.2.1 127.0.0.1 $ports[0]\n", 'mirror');
is($t->read_file('location.log'), "192.0.2.1 127.0.0.1 $ports[1]\n",
	'mirror, set in its location');

sub seen {
	my ($r, $port) = get(@_);
	my ($seen) = $r =~ /X-Seen: ([^\x0d\x0a]*)/;
	$seen =~ s/ $port$/ port/ if defined $seen;
	return $seen;
}

sub get {
	my ($port, $uri) = @_;
	my $s = IO::Socket::INET->new(
		Proto => 'tcp', PeerAddr => '127.0.0.1:' . port($port));
	my $local = $s->sockport();
	my $r = http(<<EOF_REQUEST, socket => $s);
GET $uri HTTP/1.0
X-Real-IP: 192.0.2.1

EOF_REQUEST
	return ($r || '', $local);
}
