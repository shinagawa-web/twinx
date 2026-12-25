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

    log_format head '$server_name "$request" $status';
    access_log %%TESTDIR%%/head.log head;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        client_header_timeout 1s;

        location / {
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  slow;

        client_header_timeout 2s;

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

$t->plan(19)->run();

my %open = (
	half => started('localhost', 'localhost', 0, 5),
	gap => started('localhost', 'localhost', 3, 100),
	sni => started('slow', 'slow', 0, 5),
	host => started('localhost', 'slow', 0, 100),
);
my $parts = started('localhost', 'localhost', 0, 20);
my ($rest, $next, %ended) = (1);

for (1 .. 10) {
	for my $name (keys %open) {
		my $o = $open{$name};
		$o->{s}->ping();
		my $frames = $o->{s}->read(wait => 0.01,
			all => [{ type => 'STOP_SENDING' }]);
		my %got = map { $_->{type} => $_->{code} }
			grep { $_->{type} =~ /^(RESET_STREAM|STOP_SENDING)$/ } @$frames;
		next unless %got;
		$ended{$name} = { %got, at => time() - $o->{start} };
		$next = status($o->{s}, $o->{s}->new_stream({ path => '/' }, 4))
			if $name eq 'half';
		delete $open{$name};
	}

	if ($rest && time() - $parts->{start} > 0.5) {
		$parts->{s}->raw_write($parts->{s}->build_stream(
			substr($parts->{head}, 20), sid => 0, offset => 20));
		is(status($parts->{s}, 0), 200, 'head in two parts');
		$rest = 0;
	}

	sleep 0.3;
}

for (['half', 1], ['gap', 1], ['sni', 2], ['host', 2]) {
	my ($name, $time) = @$_;
	my $got = $ended{$name} || {};
	is($got->{RESET_STREAM}, 0x101, "$name - reset");
	is($got->{STOP_SENDING}, 0x100, "$name - stop sending");
	my $at = $got->{at} || 0;
	ok($at > $time - 0.2 && $at < $time + 0.8, "$name - in time")
		or diag("ended: $at");
}

is($next, 200, 'next request');

$t->stop();

my $line = qr/\[info\] \S+ \*\d+ client timed out \(110: Connection timed out\) while/;
my $log = $t->read_file('error.log');

like($log, qr/$line reading client request, client: 127.0.0.1, server: localhost$/m,
	'log, no field read');
like($log, qr/$line reading client request, client: 127.0.0.1, server: slow, request: "GET \/ HTTP\/3.0"$/m,
	'log, fields read');
like($log, qr/$line waiting for request, client: 127.0.0.1, server: 127.0.0.1:\d+$/m,
	'log, nothing read');

my @lines = sort grep { / 408$/ } split /\n/, $t->read_file('head.log');
is_deeply(\@lines, ['localhost "-" 408', 'slow "-" 408',
	'slow "GET / HTTP/3.0" 408'], 'access log');
my $times = () = $log =~ /$line/g;
is($times, 4, 'log, once a stream');

sub started {
	my ($sni, $host, $from, $to) = @_;
	my $s = Test::Nginx::HTTP3->new(undef, sni => $sni);
	my $fields = pack('CC', 0, 0);
	$fields .= Test::Nginx::HTTP3::qpack($s, @$_) for (
		[':method', 'GET'], [':scheme', 'https'], [':path', '/'],
		[':authority', $host], ['x-a', 'a'], ['x-long', 'x' x 300]);
	my $head = "\x01" . Test::Nginx::HTTP3::build_int(length($fields))
		. $fields;
	$s->raw_write($s->build_stream(substr($head, $from, $to - $from),
		start => 1, offset => $from));
	return { s => $s, head => $head, start => time() };
}

sub status {
	my ($s, $sid) = @_;
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}
