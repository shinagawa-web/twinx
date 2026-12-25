#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Time::HiRes qw/time sleep/;

BEGIN { use FindBin; chdir($FindBin::Bin); }

use lib 'lib';
use Test::Nginx;
use Test::Nginx::HTTP3;

select STDERR; $| = 1;
select STDOUT; $| = 1;

my $t = Test::Nginx->new()->has(qw/http http_v3 cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate_key localhost.key;
    ssl_certificate localhost.crt;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        keepalive_timeout 5s;

        location / {
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  short;

        keepalive_timeout 1s;

        location / {
            return 200 ok;
        }

        location /slow {
            limit_rate 1000;
            alias %%TESTDIR%%/slow;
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

$t->write_file('slow', 'x' x 3000);

$t->plan(14)->run();

my %open = map { $_ => started() } qw/none done uni slow/;
my %ended;

is(status($open{done}{s}), 200, 'request');
$open{done}{start} = time();

$open{slow}{s}->new_stream({ path => '/slow', host => 'short' });
$open{slow}{start} = undef;

for my $i (1 .. 20) {
	for my $name (keys %open) {
		my $o = $open{$name};
		$o->{s}->ping();
		$o->{s}->insert_literal("x-$i", 'a') if $name eq 'uni';
		my $frames = $o->{s}->read(wait => 0.01,
			all => [{ type => 'CONNECTION_CLOSE' }]);
		for my $frame (@$frames) {
			$o->{body} .= $frame->{data} if $frame->{type} eq 'DATA';
			$o->{start} = time() if $name eq 'slow'
				&& $frame->{type} eq 'DATA' && $frame->{flags};
		}
		my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
		next unless $close;
		$ended{$name} = { %$close, body => $o->{body},
			at => time() - ($o->{start} || 0) };
		delete $open{$name};
	}

	sleep 0.3;
}

for my $name (qw/none done uni slow/) {
	my $got = $ended{$name} || {};
	is($got->{error}, 0x100, "$name - close code");
	is($got->{phrase}, 'keepalive timeout', "$name - close reason");
	my $at = $got->{at} || 0;
	ok($at > 0.6 && $at < 1.8, "$name - in time") or diag("ended: $at");
}

is(length($ended{slow}{body} || ''), 3000, 'slow - whole answer');

sub started {
	my $s = Test::Nginx::HTTP3->new(undef, sni => 'short');
	return { s => $s, start => time() };
}

sub status {
	my ($s) = @_;
	my $sid = $s->new_stream({ path => '/' });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}
