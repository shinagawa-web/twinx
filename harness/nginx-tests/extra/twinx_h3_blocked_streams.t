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

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  small;
        http3_max_concurrent_streams 3;

        location / {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;
        http3_max_concurrent_streams 3;

        location / {
            return 204;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  large;
        http3_max_concurrent_streams 200;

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

$t->plan(9)->run();

is(settings(8980), 128, 'settings - default');
is(settings(8981), 3, 'settings - set');
is(settings(8980, 'small'), 3, 'settings - smaller of sni');
is(settings(8981, 'large'), 200, 'settings - larger of sni');

is(blocked(17, 8980), 'served 17', 'default');
is(blocked(3, 8981), 'served 3', 'at the limit');
is(blocked(4, 8981), 'close 0x4', 'over the limit of streams');
is(blocked(3, 8980, 'small'), 'served 3', 'at the limit of sni');
is(blocked(4, 8980, 'small'), 'close 0x200 too many blocked streams',
	'over the limit of sni');

sub connect_to {
	my ($port, $sni) = @_;
	return Test::Nginx::HTTP3->new($port, $sni ? (sni => $sni) : ());
}

sub settings {
	my $s = connect_to(@_);
	my $frames = $s->read(all => [{ type => 'SETTINGS' }]);
	my ($frame) = grep { $_->{type} eq 'SETTINGS' } @$frames;
	return $frame->{7};
}

sub blocked {
	my ($n, @to) = @_;
	my $s = connect_to(@to);

	my $block = "\x02\x00" . join '',
		map { Test::Nginx::HTTP3::qpack($s, @$_) } [':method', 'GET'],
		[':scheme', 'https'], [':path', '/'], [':authority', 'localhost'];
	$block .= "\x80";
	$block = "\x01" . Test::Nginx::HTTP3::build_int(length $block) . $block;
	$s->raw_write($s->build_stream($block, start => 1, sid => 4 * $_))
		for 0 .. $n - 1;

	my $frames = $s->read(all => [{ type => 'CONNECTION_CLOSE' }],
		wait => 0.5);
	my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
	return sprintf('close 0x%x', $close->{error})
		. ($close->{error} == 0x200 ? " $close->{phrase}" : '') if $close;

	$s->insert_literal('x-a', 'b');
	$frames = $s->read(all => [map { { sid => 4 * $_, fin => 1 } }
		0 .. $n - 1], wait => 2);
	return 'served ' . grep { $_->{type} eq 'HEADERS'
		&& $_->{headers}{':status'} == 204 } @$frames;
}
