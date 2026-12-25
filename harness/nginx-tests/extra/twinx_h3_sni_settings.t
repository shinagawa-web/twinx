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

        large_client_header_buffers 4 2k;
        max_headers 3;

        location / {
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  small;

        large_client_header_buffers 2 512;
        max_headers 1;
        keepalive_requests 2;

        location / {
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  large;

        large_client_header_buffers 4 8k;
        max_headers 5;
        keepalive_time 1s;

        location / {
            return 200 ok;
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

$t->plan(20)->run();

my @long = map { ["x-$_", 'x' x 400] } 1 .. 3;

is(get('localhost', 'localhost', ['x-a', 'x' x 1500])->{status}, 200,
	'buffer - default');
isnt(get('small', 'small', ['x-a', 'x' x 1500])->{status}, 200,
	'buffer - smaller');
is(get('localhost', 'localhost', ['x-a', 'x' x 5000])->{status}, undef,
	'buffer - over the default');
is(get('large', 'large', ['x-a', 'x' x 5000])->{status}, 200,
	'buffer - larger');
is(get('small', 'localhost', @long)->{status}, 400, 'buffers - of sni');
is(get('localhost', 'small', ['x-a', 'x' x 1500])->{status}, 200,
	'buffers - not of host');

is(get('localhost', 'localhost', fields(3))->{status}, 200, 'count - default');
is(get('localhost', 'localhost', fields(4))->{status}, 400,
	'count - over the default');
is(get('small', 'small', fields(2))->{status}, 400, 'count - smaller');
is(get('large', 'large', fields(5))->{status}, 200, 'count - larger');
is(get('localhost', 'large', fields(5))->{status}, 200, 'count - of host');
is(get('large', 'small', fields(2))->{status}, 400, 'count - not of sni');
is(get('large', 'unknown', fields(4))->{status}, 400,
	'count - of the default, unknown host');

my $s = Test::Nginx::HTTP3->new(undef, sni => 'small');
my $got = ask($s, 'small');
is($got->{status}, 200, 'requests - first');
is($got->{goaway}, undef, 'requests - no goaway after the first');
$got = ask($s, 'small');
is($got->{status}, 200, 'requests - last');
is($got->{goaway}, 8, 'requests - goaway');

$s = Test::Nginx::HTTP3->new(undef, sni => 'large');
is(ask($s, 'large')->{goaway}, undef, 'time - no goaway');
select undef, undef, undef, 1.3;
is(ask($s, 'large')->{goaway}, 8, 'time - goaway');

$s = Test::Nginx::HTTP3->new(undef, sni => 'localhost');
ask($s, 'localhost') for 1 .. 2;
is(ask($s, 'localhost')->{goaway}, undef, 'requests - default');

sub fields {
	my ($n) = @_;
	return map { ["x-$_", 'a'] } 1 .. $n;
}

sub get {
	my ($sni, $host, @fields) = @_;
	return ask(Test::Nginx::HTTP3->new(undef, sni => $sni), $host, @fields);
}

sub ask {
	my ($s, $host, @fields) = @_;
	my $sid = $s->new_stream({ headers => [
		map { { name => $_->[0], value => $_->[1], mode => 4 } }
		[':method', 'GET'], [':scheme', 'https'], [':path', '/'],
		[':authority', $host], @fields] });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	push @$frames, @{ $s->read(all => [{ type => 'GOAWAY' }], wait => 0.3) }
		unless grep { $_->{type} eq 'GOAWAY' } @$frames;
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	my ($goaway) = grep { $_->{type} eq 'GOAWAY' } @$frames;
	return { status => $headers && $headers->{headers}{':status'},
		goaway => $goaway && $goaway->{last_sid} };
}
