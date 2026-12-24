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
        listen       127.0.0.1:8080;
        listen       127.0.0.1:%%PORT_8980_UDP%% quic;
        server_name  localhost;

        location / {
            return 200 "pid=$pid.";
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

$t->plan(3)->run();

my ($old) = http_get('/') =~ /pid=(\d+)\./;

my $s = half_hello(8980);
ok(IO::Select->new($s->{socket})->can_read(5), 'half a ClientHello acknowledged');

$t->reload();

my $gone;
for (1 .. 80) {
	last if $gone = !kill 0, $old;
	select undef, undef, undef, 0.1;
}

ok($gone, 'old worker gone with a handshake left open');
like(http_get('/'), qr/pid=(?!$old\.)\d+\./, 'new worker answers');

sub half_hello {
	my ($port) = @_;
	no warnings 'redefine';
	local *Test::Nginx::HTTP3::build_crypto = sub {
		my ($hello) = @_;
		return "\x06\x00" . Test::Nginx::HTTP3::build_int(100)
			. substr($hello, 0, 100);
	};
	return Test::Nginx::HTTP3->new($port, probe => 1);
}
