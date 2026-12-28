#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    log_format r '$status|$request|$uri|$request_length|$bytes_sent';

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        access_log   %%TESTDIR%%/r.log r;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        location / {
            return 204;
        }
    }
}

EOF

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

my $d = $t->testdir();

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate for localhost: $!\n";

$t->plan(2)->run();

my $worker = worker($t);

together($worker, 'GET', "/get$_") for 1 .. 3;
together($worker, 'POST', "/post$_") for 1 .. 3;

select undef, undef, undef, 0.5;

$t->stop();

my @lines = split /\n/, $t->read_file('r.log');
is(scalar @lines, 6, 'each request is logged');
is(scalar(grep { /^400\|/ } @lines), 6, 'with 400');

###############################################################################

sub worker {
	my ($t) = @_;
	my $master = $t->read_file('nginx.pid');
	chomp $master;
	for my $stat (glob '/proc/[0-9]*/stat') {
		open my $f, '<', $stat or next;
		my $line = <$f> // '';
		return $1 if $line =~ /^(\d+) .*\) \S $master /;
	}
	die "no worker of $master\n";
}

sub together {
	my ($worker, $method, $path) = @_;
	my $s = Test::Nginx::HTTP3->new();
	kill 'STOP', $worker;
	my $sid = $s->new_stream({ body_more => 1, headers => [
		{ name => ':method', value => $method },
		{ name => ':scheme', value => 'https' },
		{ name => ':path', value => $path },
		{ name => ':authority', value => 'localhost' }]});
	select undef, undef, undef, 0.1;
	$s->reset_stream($sid, 0x010c);
	select undef, undef, undef, 0.1;
	kill 'CONT', $worker;
	$s->read(all => [{ type => 'RESET_STREAM' }], wait => 0.5);
}

###############################################################################
