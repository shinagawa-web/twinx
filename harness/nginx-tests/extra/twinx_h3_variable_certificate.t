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

my $t = Test::Nginx->new()->has(qw/http http_ssl http_v3 rewrite cryptx/)
	->has_daemon('openssl')->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate $ssl_server_name.crt;
    ssl_certificate_key $ssl_server_name.key;

    server {
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        return       200 "alone $ssl_server_name";
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  fixed;

        ssl_certificate fixed.crt;
        ssl_certificate_key fixed.key;

        return       200 "fixed $ssl_server_name";
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  one two missing;
        return       200 "variable $ssl_server_name";
    }

    server {
        listen       127.0.0.1:%%PORT_8981_UDP%% quic;
        server_name  old;

        ssl_protocols TLSv1.1;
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

foreach my $name ('fixed', 'one', 'two', 'old') {
	system('openssl req -x509 -new '
		. "-config $d/openssl.conf -subj /CN=$name/ "
		. "-out $d/$name.crt -keyout $d/$name.key "
		. ">>$d/openssl.out 2>&1") == 0
		or die "Can't create certificate for $name: $!\n";
}

$t->plan(10)->run();

is(get(8980, 'one'), 'one: alone one', 'alone');
is(get(8980, 'two'), 'two: alone two', 'alone - other name');
is(refusal(8980, 'missing'), 0x100 + 80, 'alone - no certificate');

is(get(8981, 'fixed'), 'fixed: fixed fixed', 'beside - fixed');
is(get(8981, 'one'), 'one: variable one', 'beside - variable');
is(get(8981, 'two'), 'two: variable two', 'beside - other name');
is(refusal(8981, 'missing'), 0x100 + 80, 'beside - no certificate');

ok(refusal(8981, 'old'), 'beside - no version');

$t->stop();

my @lines = grep { /\[error\].*cannot load certificate "[^"]*missing\.crt"/ }
	split /\n/, $t->read_file('error.log');
is(scalar @lines, 2, 'failures logged');
is(scalar(grep { /while handling frames, client: 127\.0\.0\.1, server: / }
	@lines), 2, 'failures logged - connection');

sub get {
	my ($port, $name) = @_;
	my $s = Test::Nginx::HTTP3->new($port, sni => $name) or return '';
	my ($cn) = $s->{tlsm}{cert} =~ /\x55\x04\x03..(fixed|one|two)/s;
	my $sid = $s->new_stream({ host => $name });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	my $body = join '', map { $_->{data} } grep { $_->{type} eq 'DATA' } @$frames;
	return ($cn // '') . ": $body";
}

sub refusal {
	my ($port, $name) = @_;
	my $s = Test::Nginx::HTTP3->new($port, sni => $name, probe => 1);
	my $frames = eval { $s->read(all => [{ type => 'CONNECTION_CLOSE' }]) } || [];
	my ($frame) = grep { $_->{type} eq 'CONNECTION_CLOSE' } @$frames;
	return $frame->{error};
}
