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

        keepalive_timeout 1s;

        location / {
            send_timeout 1s;
        }

        location /ok {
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

my %size = (small => 20000, middle => 90000, large => 400000);
$t->write_file($_, 'x' x $size{$_}) for keys %size;

$t->plan(15)->run();

my %open = map { $_ => started("/$_") } qw/small middle large/;
my $slow = started('/middle');
my ($window, $opened, $body, $next, %ended, %closed) = (1024, time(), '');

for (1 .. 18) {
	for my $name (keys %open) {
		my $o = $open{$name};
		$o->{s}->ping();
		my $frames = $o->{s}->read(wait => 0.01,
			all => [{ type => 'CONNECTION_CLOSE' }]);
		my ($reset) = grep { $_->{type} eq 'RESET_STREAM' } @$frames;
		if ($reset) {
			$ended{$name} = { code => $reset->{code},
				at => time() - $o->{start} };
			$next = status($o->{s}) if $name eq 'large';
			$o->{start} = time();
		}
		my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
		next unless $close;
		$closed{$name} = { %$close, at => time() - $o->{start} };
		delete $open{$name};
	}

	$body .= taken($slow->{s});
	if (time() - $opened > 0.5) {
		$window += $window < 20000 ? 4096 : 102400;
		$slow->{s}->h3_max_data($window, 0);
		$opened = time();
	}

	sleep 0.25;
}

for my $name (qw/middle large/) {
	my $got = $ended{$name} || {};
	is($got->{code}, 0x101, "$name - reset");
	in_time($got->{at}, "$name - in time");
	$got = $closed{$name} || {};
	is($got->{phrase}, 'keepalive timeout', "$name - keepalive timeout");
	in_time($got->{at}, "$name - closed in time");
}

is($next, 200, 'next request');
is($ended{small}, undef, 'small - not reset');
is(length($body), $size{middle}, 'slow - whole answer');

$t->stop();

my $log = $t->read_file('error.log');
my $line = qr/\[info\] \S+ \*\d+ client timed out \(110: Connection timed out\) while/;

for my $name (qw/middle large/) {
	like($log, qr/$line sending response to client, client: 127.0.0.1, server: localhost, request: "GET \/$name HTTP\/3.0"$/m,
		"$name - log");
}

my $times = () = $log =~ /$line/g;
is($times, 2, 'log, once a stream');
unlike($log, qr/client timed out.*small/, 'small - no log');

sub started {
	my ($path) = @_;
	my $s = Test::Nginx::HTTP3->new(undef, opts => { 5 => 1024 });
	$s->new_stream({ path => $path });
	return { s => $s, start => time() };
}

sub taken {
	my ($s) = @_;
	my $frames = $s->read(wait => 0.01, all => [{ sid => 0, fin => 1 }]);
	return join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
}

sub in_time {
	my ($at, $name) = @_;
	ok($at && $at > 0.6 && $at < 1.8, $name) or diag('at: ' . ($at || ''));
}

sub status {
	my ($s) = @_;
	my $sid = $s->new_stream({ path => '/ok' });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}
