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
	->has(qw/socket_ssl/)->has_daemon('openssl')
	->write_file_expand('nginx.conf', <<'EOF');

%%TEST_GLOBALS%%

daemon off;

events {
}

http {
    %%TEST_GLOBALS_HTTP%%

    ssl_certificate localhost.crt;
    ssl_certificate_key localhost.key;
    ssl_protocols TLSv1.3;

    server {
        listen       127.0.0.1:8443 ssl;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        return 200 "id:$ssl_session_id:$ssl_session_reused:";
    }
}

EOF

my $d = $t->testdir();

$t->write_file('openssl.conf', <<EOF);
[ req ]
default_bits = 2048
encrypt_key = no
distinguished_name = req_distinguished_name
[ req_distinguished_name ]
EOF

system('openssl req -x509 -new '
	. "-config $d/openssl.conf -subj /CN=localhost/ "
	. "-out $d/localhost.crt -keyout $d/localhost.key "
	. ">>$d/openssl.out 2>&1") == 0
	or die "Can't create certificate: $!\n";

$t->plan(5)->run();

like(http_get('/', SSL => 1), qr/id:[0-9a-f]{64}:\.:/, 'id over https');

my $s = Test::Nginx::HTTP3->new();
my $new = get($s);
like($new, qr/^id:[0-9a-f]{64}:\.:$/, 'id of a new session');
is(get($s), $new, 'same id in the same connection');

my $r = Test::Nginx::HTTP3->new(8980, psk_list => $s->{psk_list});
my $resumed = get($r);
like($resumed, qr/^id:[0-9a-f]{64}:r:$/, 'id of a resumed session');
isnt(substr($resumed, 3, 64), substr($new, 3, 64), 'resumed session has its own id');

sub get {
	my ($s) = @_;
	my $sid = $s->new_stream({ path => '/' });
	my $frames = $s->read(all => [{ sid => $sid, fin => 1 }]);
	return join '', map { $_->{data} }
		grep { $_->{type} eq "DATA" } @$frames;
}
