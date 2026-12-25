#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http proxy rewrite upstream_hash/)
	->has(qw/upstream_least_conn upstream_ip_hash upstream_random/)->plan(7);

$t->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    upstream u { server multi.test:%%PORT_8081%%; }
    upstream least { least_conn; server multi.test:%%PORT_8081%%; }
    upstream chash { hash k consistent; server multi.test:%%PORT_8081%%; }
    upstream d { server multi.test:%%PORT_8082%%; }
    upstream hash { hash $arg_k; server multi.test:%%PORT_8082%%; }
    upstream ip { ip_hash; server multi.test:%%PORT_8082%%; }
    upstream random { random; server multi.test:%%PORT_8082%%; }

    server {
        listen       127.0.0.1:8080;
        server_name  localhost;

        location /u { proxy_pass http://u; }
        location /least { proxy_pass http://least; }
        location /chash { proxy_pass http://chash; }
        location /d { proxy_pass http://d; }
        location /hash { proxy_pass http://hash; }
        location /ip { proxy_pass http://ip; }
        location /random { proxy_pass http://random; }
    }

    server {
        listen       127.0.0.1:%%PORT_8081%%;
        listen       127.0.0.2:%%PORT_8081%%;
        listen       127.0.0.3:%%PORT_8081%%;
        listen       127.0.0.2:%%PORT_8082%%;
        listen       127.0.0.3:%%PORT_8082%%;
        server_name  localhost;

        location / { return 200 "B$server_addr"; }
    }
}

EOF

$t->run();

my $all = 'B127.0.0.1 x2 B127.0.0.2 x2 B127.0.0.3 x2';

is(tally('/u'), $all, 'round robin');
is(tally('/least'), $all, 'least_conn');
is(tally('/chash'), $all, 'consistent hash');

unlike(tally('/d'), qr/none/, 'round robin, first address not listening');
unlike(tally('/hash'), qr/none/, 'hash, first address not listening');
unlike(tally('/ip'), qr/none/, 'ip_hash, first address not listening');
unlike(tally('/random'), qr/none/, 'random, first address not listening');

sub tally {
	my ($uri) = @_;
	my %n;
	for my $k (1 .. 6) {
		my $r = http_get("$uri?k=$k") // '';
		$n{$r =~ /(B127\.0\.0\.\d)/ ? $1 : 'none'}++;
	}
	return join ' ', map { "$_ x$n{$_}" } sort keys %n;
}
