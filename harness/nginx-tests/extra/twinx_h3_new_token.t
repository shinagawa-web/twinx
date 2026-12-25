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

$t->plan(4)->run();

my ($status, $tokens) = get(8980);
is($status, 200, 'retry off - answered');
is($tokens, 0, 'retry off - no NEW_TOKEN');

($status, $tokens) = get(8981);
is($status, 200, 'retry on - answered');
ok($tokens, 'retry on - NEW_TOKEN');

sub get {
	my ($port) = @_;
	my $s = Test::Nginx::HTTP3->new($port);
	my $sid = $s->new_stream({ path => '/' });
	my $frames = $s->read(wait => 1, all => [{ type => 'NEVER' }]);
	my ($headers) = grep { $_->{type} eq 'HEADERS' } @$frames;
	return ($headers && $headers->{headers}{':status'},
		scalar grep { $_->{type} eq 'NEW_TOKEN' } @$frames);
}
