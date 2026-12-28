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

my $t = Test::Nginx->new()->has(qw/http http_v3 rewrite cryptx/)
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
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  localhost;

        quic_retry on;

        location / {
            return 200 ok;
        }
    }

    server {
        listen       127.0.0.1:%%PORT_8982_UDP%% quic;
        server_name  localhost;

        quic_retry on;
        quic_host_key host.key;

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

$t->write_file('host.key', 'x' x 32);

$t->plan(6)->run();

my ($status, $tokens) = get(8980);
is($status, 200, 'retry off - answered');
is($tokens, 0, 'retry off - no NEW_TOKEN');

($status, $tokens) = get(8981);
is($status, 200, 'retry on - answered');
ok($tokens, 'retry on - NEW_TOKEN');

my $token = new_token(8982);

$t->stop();
$t->run();
is(answer(8982, $token), 'served', 'token after a restart with the same key');

$t->stop();
$t->write_file('host.key', 'y' x 32);
$t->run();
is(answer(8982, $token), 'closed 11',
	'token after a restart with another key');

sub get {
	my ($port) = @_;
	my $s = Test::Nginx::HTTP3->new($port);
	my $sid = $s->new_stream({ path => '/' });
	my $frames = $s->read(wait => 1, all => [{ type => 'NEVER' }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return ($headers && $headers->{headers}{':status'},
		scalar grep { $_->{type} eq 'NEW_TOKEN' } @$frames);
}

sub new_token {
	my ($port) = @_;
	my $s = Test::Nginx::HTTP3->new($port) or die "no connection\n";
	my $frames = $s->read(all => [{ type => 'NEW_TOKEN' }]);
	my ($frame) = grep { $_->{type} eq 'NEW_TOKEN' } @$frames;
	return $frame ? $frame->{token} : die "no NEW_TOKEN\n";
}

sub answer {
	my ($port, $token) = @_;
	my $s = Test::Nginx::HTTP3->new($port, probe => 1, token => $token);
	return 'nothing' unless IO::Select->new($s->{socket})->can_read(5);
	$s->{socket}->recv(my $buf, 65527, Socket::MSG_PEEK);
	my (undef, $plain) = (bless { %$s }, ref $s)->decrypt_aead($buf);
	my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' }
		@{Test::Nginx::HTTP3::parse_frames($plain)};
	return "closed $close->{error}" if $close;
	$s->handshake();
	return $s->{keys}[3] ? 'served' : 'unfinished';
}
