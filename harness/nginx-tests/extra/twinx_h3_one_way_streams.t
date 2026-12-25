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

$t->plan(6)->run();

my $s = Test::Nginx::HTTP3->new();
is(parameter($s->{tp}, 9), 3, 'three one-way streams told');

one_way($s, 10, "\x03", start => 1);
is(status($s), 204, 'served with control, encoder and decoder streams');

one_way($s, 14, "\x21", start => 1);
my $frames = $s->read(all => [{ type => 'CONNECTION_CLOSE' }], wait => 2);
my ($frame) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
is($frame->{error}, 4, 'fourth one-way stream refused');

$s = Test::Nginx::HTTP3->new();
one_way($s, 10, "\x21");
$frames = $s->read(all => [{ type => 'MAX_STREAMS' }], wait => 2);
($frame) = grep { $_->{type} eq 'MAX_STREAMS' } @$frames;
is($frame->{uni}, 1, 'limit of one-way streams raised after one ended');
is($frame->{val}, 4, 'limit raised by one');

one_way($s, 14, "\x21", start => 1);
$frames = $s->read(all => [{ type => 'CONNECTION_CLOSE' }], wait => 2);
($frame) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
is($frame->{error}, 0x103, 'fourth one-way stream refused after one ended');

sub one_way {
	my ($s, $sid, $data, %extra) = @_;
	$s->raw_write($s->build_stream($data, sid => $sid, %extra));
}

sub status {
	my ($s) = @_;
	my $sid = $s->new_stream();
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }], wait => 5);
	my ($frame) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $frame->{headers}{':status'};
}

sub parameter {
	my ($tp, $id) = @_;
	my $at = 0;
	while ($at < length($tp)) {
		my @v;
		for (1 .. 2) {
			my ($n, $v) = Test::Nginx::HTTP3::parse_int(
				substr($tp, $at));
			$at += $n;
			push @v, $v;
		}
		return (Test::Nginx::HTTP3::parse_int(
			substr($tp, $at, $v[1])))[1] if $v[0] == $id;
		$at += $v[1];
	}
	return;
}
