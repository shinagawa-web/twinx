#!/usr/bin/perl

use warnings;
use strict;

use Test::More;

use Time::HiRes qw/ sleep time /;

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

        quic_retry on;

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

$t->plan(2)->run();

my $second = int(time()) + 1;
till($second + 0.03);
my ($early, $late) = map { retried(8980) } 1 .. 2;

till($second + 3.3);
is(answer($early), 'served', 'token in the third second after its own');

till($second + 4.3);
is(answer($late), 'closed 11', 'token in the fourth second after its own');

sub till {
	my ($at) = @_;
	my $left = $at - time();
	sleep($left) if $left > 0;
}

sub retried {
	my ($port) = @_;
	my $s = Test::Nginx::HTTP3->new($port, probe => 1);
	IO::Select->new($s->{socket})->can_read(5) or die "no Retry\n";
	$s->{socket}->sysread(my $buf, 65527);
	(undef, undef, $s->{token}) = $s->decrypt_retry($buf);
	return $s;
}

sub answer {
	my ($s) = @_;
	$s->retry(probe => 1);
	return 'nothing' unless IO::Select->new($s->{socket})->can_read(1);
	$s->{socket}->recv(my $buf, 65527, Socket::MSG_PEEK);
	my (undef, $plain) = (bless { %$s }, ref $s)->decrypt_aead($buf);
	my ($close) = grep { $_->{type} eq 'CONNECTION_CLOSE' }
		@{Test::Nginx::HTTP3::parse_frames($plain)};
	return "closed $close->{error}" if $close;
	$s->handshake();
	return $s->{keys}[3] ? 'served' : 'unfinished';
}
