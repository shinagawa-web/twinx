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
    ssl_early_data on;

    keepalive_timeout 10s;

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

        client_header_timeout 5s;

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

$t->plan(9)->run();

my $first = Test::Nginx::HTTP3->new();
status($first);

my %open = (
	half => { level => 0, start => time(), s => half_hello() },
	unfinished => { level => 2, start => time(),
		s => Test::Nginx::HTTP3->new(undef, sni => 'slow',
			start_chain => 1) },
	early => { level => 2, start => time(),
		s => Test::Nginx::HTTP3->new(undef, start_chain => 1,
			psk_list => $first->{psk_list},
			early_data => { path => '/' }) },
	complete => { level => 3, start => time(),
		s => Test::Nginx::HTTP3->new() },
);

for (1 .. 16) {
	for my $o (values %open) {
		$o->{s}->ping($o->{level}) unless $o->{at};
		my $frames = $o->{s}->read(wait => 0.01,
			all => [{ type => 'CONNECTION_CLOSE' }]);
		for (grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames) {
			$o->{at} ||= time() - $o->{start};
			$o->{sent}{join ' ', map { $_ // 'none' }
				@$_{qw/error frame_type phrase/}} = 1;
		}
	}

	sleep 0.06;
}

for my $name (qw/half unfinished/) {
	my $at = $open{$name}{at} || 0;
	ok($at > 0.8 && $at < 1.5, "$name - in time") or diag("ended: $at");
	is_deeply($open{$name}{sent}, { '0 0 ' => 1 }, "$name - close");
}

is($open{early}{at}, undef, 'early data - not ended');
$open{early}{s}->send_chain();
is(status($open{early}{s}), 200, 'early data - request');

is($open{complete}{at}, undef, 'complete - not ended');
is(status($open{complete}{s}), 200, 'complete - request');

my $pid = $t->read_file('nginx.pid');
kill 'TERM', $pid;
waitpid($pid, 0);
$t->{_started} = 0;

unlike($t->read_file('error.log'), qr/timed out/, 'no line in the log');

sub half_hello {
	no warnings 'redefine';
	local *Test::Nginx::HTTP3::build_crypto = sub {
		my ($hello) = @_;
		return "\x06\x00" . Test::Nginx::HTTP3::build_int(100)
			. substr($hello, 0, 100);
	};
	return Test::Nginx::HTTP3->new(undef, probe => 1);
}

sub status {
	my ($s) = @_;
	my $sid = $s->new_stream({ path => '/' });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return $headers && $headers->{headers}{':status'};
}
