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

my $t = Test::Nginx->new()->has(qw/http http_v3 proxy rewrite cryptx/)
	->has_daemon('openssl')->plan(9)
	->write_file_expand('nginx.conf', <<'EOF');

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

        http3_stream_buffer_size 128m;
        client_max_body_size 16m;
        client_body_buffer_size 16m;

        location / {
            proxy_pass http://127.0.0.1:8081;
        }
    }

    server {
        listen       127.0.0.1:8081;
        server_name  localhost;

        client_max_body_size 16m;

        location / {
            return 200 $http_content_length;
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

$t->run();

my $s = Test::Nginx::HTTP3->new();
my $sid = $s->new_stream({ method => 'POST', body_more => 1 });
my $size = 2000000;

my $frames = pieces($s, $sid, $s->{streams}{$sid}{sent}, "\x00"
	. Test::Nginx::HTTP3::build_int($size) . 'x' x $size, 1);
push @$frames, @{ $s->read(all => [{ sid => $sid, fin => 1 }]) }
	unless grep { defined $_->{sid} && $_->{sid} == $sid && $_->{flags} }
		@$frames;

ok(!closed($frames), 'DATA - connection kept');

my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
is($headers && $headers->{headers}{':status'}, 200, 'DATA - status');
is(join('', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames), $size,
	'DATA - body taken');

$s = Test::Nginx::HTTP3->new();
$sid = $s->new_stream({ method => 'POST', body_more => 1 });

my $close = closed(pieces($s, $sid, $s->{streams}{$sid}{sent},
	"\x21\x00" x 4600000));
is($close && $close->{error}, 256, 'request stream - H3_NO_ERROR');
is($close && $close->{phrase}, 'HTTP/3 flood detected',
	'request stream - reason');

$s = Test::Nginx::HTTP3->new();
$close = closed(pieces($s, 6, 0, "\x00\x04\x00" . "\x21\x00" x 4600000));
is($close && $close->{error}, 256, 'control stream - H3_NO_ERROR');
is($close && $close->{phrase}, 'HTTP/3 flood detected',
	'control stream - reason');

$t->stop();

my $log = $t->read_file('error.log');
like($log, qr!\[info\] .* http3 flood detected, client: 127\.0\.0\.1, server: localhost, request: "POST / HTTP/3\.0"$!m,
	'request stream - log');
like($log, qr!\[info\] .* http3 flood detected while waiting for request, client: 127\.0\.0\.1, server: 127\.0\.0\.1:\d+$!m,
	'control stream - log');

sub pieces {
	my ($s, $sid, $offset, $data, $fin) = @_;
	my ($at, $piece, @came) = (0, 1350);

	while ($at < length($data)) {
		$s->{pn}[0][3]++;

		for (1 .. 32) {
			last if $at >= length($data);
			my $last = $at + $piece >= length($data);
			$s->raw_write($s->build_stream(substr($data, $at, $piece),
				sid => $sid, offset => $offset + $at,
				start => !($last && $fin)));
			$at += $piece;
		}

		my $sent = $s->{pn}[0][3];

		while (1) {
			my $frames = $s->read(all => [{ type => 'ACK' }], wait => 1);
			push @came, @$frames;
			return \@came if closed($frames);
			last if !@$frames;
			last if grep { $_->{type} eq 'ACK'
				&& $_->{largest} >= $sent } @$frames;
		}
	}

	return \@came;
}

sub closed {
	my ($frames) = @_;
	my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
	return $close;
}
